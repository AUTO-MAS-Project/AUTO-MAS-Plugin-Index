"""市场侧按固定宿主规则与实际 wheel SHA-256 独立复跑并签发合规证据。"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from http.client import HTTPException
from pathlib import Path, PurePosixPath
from typing import Literal
from urllib.parse import urlsplit

from packaging.tags import Tag, compatible_tags, cpython_tags, mac_platforms
from packaging.utils import parse_wheel_filename
from packaging.version import InvalidVersion, Version

from .http import get_bytes
from .protocol import package_key

ComplianceMode = Literal["off", "report", "enforce"]
EnforcementMode = Literal["shadow", "enforce-new", "enforce-strict"]
CandidateOrigin = Literal["official", "community"]

_MAX_WHEEL_BYTES = 32 * 1024 * 1024
_MAX_WHEELS_PER_PACKAGE = 16
_MAX_PACKAGE_WHEEL_BYTES = 128 * 1024 * 1024
_MAX_WHEEL_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
_MAX_WHEEL_MEMBERS = 4096
_DEFAULT_SUBPROCESS_TIMEOUT = 60.0
_HOST_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_PYTHON_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
_VALID_MODES = frozenset({"off", "report", "enforce"})
_VALID_ENFORCEMENTS = frozenset({"shadow", "enforce-new", "enforce-strict"})
_VALID_SEVERITIES = frozenset({"BLOCKER", "ERROR", "WARN"})
_STRIPPED_SUBPROCESS_ENV_VARS = frozenset(
    {
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "AUTO_MAS_ENV",
        "AUTO_MAS_DEV_CORE_VERSION",
        "AUTO_MAS_COMPLIANCE_MODE",
    }
)
TARGET_PYTHON_VERSION = "3.12.13"
_TARGET_PY_VERSION = (3, 12)
_LINUX_GLIBC_MAX_MINOR = 28
_MACOS_MAX_VERSION = (13, 0)
_PURE_WHEEL_TARGETS: tuple[str, ...] = ("win_amd64", "linux_x86_64")
_ALL_TARGETS: tuple[str, ...] = (
    "win_amd64",
    "win_arm64",
    "linux_x86_64",
    "linux_aarch64",
    "macosx_x86_64",
    "macosx_arm64",
)
_CHECK_SCOPE: dict[str, object] = {
    "static": True,
    "install_deps": False,
    "verify_uv": False,
    "runtime": False,
    "single_wheel_peer_isolation": False,
    "pure_wheel_targets": list(_PURE_WHEEL_TARGETS),
    "unverified_pure_wheel_targets": [
        target for target in _ALL_TARGETS if target not in _PURE_WHEEL_TARGETS
    ],
    "artifact_payload_scope": "direct_wheel_members_only",
}


class _WheelIdentityMismatchError(ValueError):
    """实包 wheel 内部声明的插件身份（或共享库标记）与目录条目不一致。"""


def load_json_strict(text: str) -> object:
    """解析 JSON，拒绝同层级重复键及 NaN/Infinity 非常规常量。"""

    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key!r}")
            result[key] = value
        return result

    def reject_constant(token: str) -> object:
        raise ValueError(f"disallowed JSON constant: {token!r}")

    return json.loads(
        text,
        object_pairs_hook=reject_duplicates,
        parse_constant=reject_constant,
    )


def _target_platforms(target: str) -> list[str]:
    if target in {"win_amd64", "win_arm64"}:
        return [target]
    if target in {"linux_x86_64", "linux_aarch64"}:
        arch = target.removeprefix("linux_")
        plats = [f"manylinux_2_{minor}_{arch}" for minor in range(_LINUX_GLIBC_MAX_MINOR, 4, -1)]
        plats.append(f"manylinux2014_{arch}")
        if arch == "x86_64":
            plats.extend([f"manylinux2010_{arch}", f"manylinux1_{arch}"])
        plats.append(f"linux_{arch}")
        return plats
    if target == "macosx_x86_64":
        return list(mac_platforms(_MACOS_MAX_VERSION, "x86_64"))
    if target == "macosx_arm64":
        return list(mac_platforms(_MACOS_MAX_VERSION, "arm64"))
    return []


_TARGET_TAG_SETS: dict[str, frozenset[Tag]] = {
    target: frozenset(
        [
            *cpython_tags(
                python_version=_TARGET_PY_VERSION,
                abis=[f"cp{_TARGET_PY_VERSION[0]}{_TARGET_PY_VERSION[1]}"],
                platforms=_target_platforms(target),
            ),
            *compatible_tags(
                python_version=_TARGET_PY_VERSION,
                interpreter=f"cp{_TARGET_PY_VERSION[0]}{_TARGET_PY_VERSION[1]}",
                platforms=_target_platforms(target),
            ),
        ]
    )
    for target in _ALL_TARGETS
}
_PURE_ANY_TAGS: frozenset[Tag] = frozenset(
    tag for tag in _TARGET_TAG_SETS["linux_x86_64"] if tag.platform == "any"
)


@dataclass(frozen=True)
class AllowArtifact:
    """维护者按实际 wheel SHA-256 显式豁免的制品记录。"""

    sha256: str
    reason: str


@dataclass(frozen=True)
class CompliancePolicy:
    """市场侧合规复跑配置（固定规则提交、官方来源清单与显式摘要白名单）。"""

    host_repository: str
    host_commit: str
    mode: ComplianceMode = "report"
    enforcement: EnforcementMode = "enforce-new"
    release_mode: bool = False
    official_organizations: frozenset[str] = frozenset({"auto-mas"})
    official_packages: frozenset[str] = frozenset()
    allow_artifacts: tuple[AllowArtifact, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.host_repository, str) or not _REPO_RE.fullmatch(
            self.host_repository
        ):
            raise ValueError("compliance host_repository must be owner/repo")
        if not isinstance(self.host_commit, str) or not _HOST_COMMIT_RE.fullmatch(self.host_commit):
            raise ValueError("compliance host_commit must be a 40-char lowercase hex SHA")
        if self.mode not in _VALID_MODES:
            raise ValueError("compliance mode must be off, report, or enforce")
        if self.enforcement not in _VALID_ENFORCEMENTS:
            raise ValueError(
                "compliance enforcement must be shadow, enforce-new, or enforce-strict"
            )
        if self.mode == "enforce" and self.enforcement == "shadow":
            raise ValueError("compliance mode 'enforce' cannot use enforcement 'shadow'")
        if type(self.release_mode) is not bool:
            raise ValueError("compliance release_mode must be a boolean")
        seen_digests: set[str] = set()
        for item in self.allow_artifacts:
            if item.sha256 in seen_digests:
                raise ValueError(f"duplicate allow_artifacts sha256: {item.sha256}")
            seen_digests.add(item.sha256)

    @classmethod
    def from_config(cls, raw: object) -> CompliancePolicy:
        if not isinstance(raw, dict):
            raise ValueError("compliance config must be a JSON object")
        repo = raw.get("host_repository")
        commit = raw.get("host_commit")
        mode = raw.get("mode", "report")
        enforcement = raw.get("enforcement", "enforce-new")
        release_mode = raw.get("release_mode", False)
        if not isinstance(repo, str) or not _REPO_RE.fullmatch(repo):
            raise ValueError("compliance host_repository must be owner/repo")
        if not isinstance(commit, str) or not _HOST_COMMIT_RE.fullmatch(commit):
            raise ValueError("compliance host_commit must be a 40-char lowercase hex SHA")
        if not isinstance(mode, str) or mode not in _VALID_MODES:
            raise ValueError("compliance mode must be off, report, or enforce")
        if not isinstance(enforcement, str) or enforcement not in _VALID_ENFORCEMENTS:
            raise ValueError(
                "compliance enforcement must be shadow, enforce-new, or enforce-strict"
            )
        if mode == "enforce" and enforcement == "shadow":
            raise ValueError("compliance mode 'enforce' cannot use enforcement 'shadow'")
        if type(release_mode) is not bool:
            raise ValueError("compliance release_mode must be a boolean")

        raw_orgs = raw.get("official_organizations", ["auto-mas"])
        raw_pkgs = raw.get("official_packages", [])
        raw_allows = raw.get("allow_artifacts", [])
        if not isinstance(raw_orgs, list) or not all(
            isinstance(item, str) and item.strip() for item in raw_orgs
        ):
            raise ValueError("official_organizations must be a list of nonempty strings")
        if not isinstance(raw_pkgs, list) or not all(
            isinstance(item, str) and item.strip() for item in raw_pkgs
        ):
            raise ValueError("official_packages must be a list of nonempty strings")
        if not isinstance(raw_allows, list):
            raise ValueError("allow_artifacts must be a list")

        allow_list: list[AllowArtifact] = []
        seen_digests: set[str] = set()
        for item in raw_allows:
            if not isinstance(item, dict):
                raise ValueError("each allow_artifacts entry must be an object")
            digest = item.get("sha256")
            reason = item.get("reason")
            if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest.lower()):
                raise ValueError("allow_artifacts sha256 must be a 64-char hex digest")
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError("allow_artifacts reason must be a nonempty string")
            lower_digest = digest.lower()
            if lower_digest in seen_digests:
                raise ValueError(f"duplicate allow_artifacts sha256: {lower_digest}")
            seen_digests.add(lower_digest)
            allow_list.append(AllowArtifact(sha256=lower_digest, reason=reason.strip()))

        return cls(
            host_repository=repo,
            host_commit=commit,
            mode=mode,
            enforcement=enforcement,
            release_mode=release_mode,
            official_organizations=frozenset(item.strip().lower() for item in raw_orgs),
            official_packages=frozenset(package_key(item.strip()) for item in raw_pkgs),
            allow_artifacts=tuple(allow_list),
        )

    def with_mode(self, mode: ComplianceMode) -> CompliancePolicy:
        if mode not in _VALID_MODES:
            raise ValueError("compliance mode must be off, report, or enforce")
        return CompliancePolicy(
            host_repository=self.host_repository,
            host_commit=self.host_commit,
            mode=mode,
            enforcement=self.enforcement,
            release_mode=self.release_mode,
            official_organizations=self.official_organizations,
            official_packages=self.official_packages,
            allow_artifacts=self.allow_artifacts,
        )


@dataclass(frozen=True)
class WheelSpec:
    """PyPI 公开元数据中的单个目标版本 wheel 条目。"""

    filename: str
    url: str
    sha256: str


@dataclass(frozen=True)
class VerifiedWheel:
    """已下载并校验完 SHA-256 与归档边界的本地 wheel 文件。"""

    filename: str
    sha256: str
    path: Path


@dataclass(frozen=True)
class PackageComplianceResult:
    """单个插件在市场侧的合规复跑结论。"""

    package_name: str
    plugin_name: str
    version: str
    candidate_origin: CandidateOrigin
    status: Literal["pass", "fail", "error"]
    blocked: bool
    tool_error: bool
    wheels: tuple[dict[str, object], ...]
    allowlisted_artifacts: tuple[dict[str, str], ...]
    blocking_rules: tuple[str, ...]
    findings_count: int
    findings: tuple[dict, ...]
    checked_targets: tuple[str, ...] = ()
    wheel_checks: tuple[dict[str, object], ...] = ()
    host_core_version: str | None = None
    error: str | None = None

    def to_evidence_entry(self) -> dict:
        entry: dict = {
            "plugin_name": self.plugin_name,
            "version": self.version,
            "candidate_origin": self.candidate_origin,
            "status": self.status,
            "blocked": self.blocked,
            "tool_error": self.tool_error,
            "checked_targets": list(self.checked_targets),
            "wheels": list(self.wheels),
            "wheel_checks": list(self.wheel_checks),
            "allowlisted_artifacts": list(self.allowlisted_artifacts),
            "findings_count": self.findings_count,
            "blocking_rules": list(self.blocking_rules),
            "findings": list(self.findings),
        }
        if self.host_core_version is not None:
            entry["host_core_version"] = self.host_core_version
        if self.error is not None:
            entry["error"] = self.error
        return entry


def resolve_target_python_version(host_repo: Path) -> str:
    """读取固定宿主仓库的 .python-version（须为三段精确版本号），确保补丁号 marker 一致。"""
    version_file = Path(os.path.abspath(host_repo)) / ".python-version"
    try:
        raw = version_file.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return TARGET_PYTHON_VERSION
    if _PYTHON_VERSION_RE.fullmatch(raw):
        parsed = Version(raw)
        if (parsed.major, parsed.minor) == _TARGET_PY_VERSION:
            return raw
    return TARGET_PYTHON_VERSION


def verify_host_repo(host_repo: Path, expected_commit: str) -> bool:
    """强校验固定宿主仓库脚本存在、含 .git 元数据、HEAD 精确匹配且源码工作树干净。"""
    resolved = Path(os.path.abspath(host_repo))
    script = resolved / "scripts" / "plugin_compliance_check.py"
    if not script.is_file():
        raise ValueError(f"host compliance script not found: {script}")
    if not (resolved / ".git").exists():
        raise ValueError(f"host compliance repo missing .git metadata: {resolved}")

    def _run_git(*git_args: str) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                ["git", "-C", str(resolved), *git_args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError(f"failed to inspect host git repo: {exc}") from exc

    head = _run_git("rev-parse", "HEAD")
    actual_commit = head.stdout.strip()
    if head.returncode != 0 or actual_commit != expected_commit:
        raise ValueError(
            f"host repo HEAD mismatch: expected {expected_commit}, got {actual_commit!r}"
        )

    tracked = _run_git("status", "--porcelain", "--untracked-files=no")
    if tracked.returncode != 0 or tracked.stdout.strip():
        raise ValueError("host compliance repo has uncommitted tracked modifications")

    untracked = _run_git(
        "status",
        "--porcelain",
        "--untracked-files=normal",
        "--",
        "app",
        "scripts",
        "plugins",
        "uv.lock",
        "pyproject.toml",
        ".python-version",
    )
    if untracked.returncode != 0 or untracked.stdout.strip():
        raise ValueError("host compliance repo has untracked or modified source files")
    return True


def resolve_candidate_origin(policy: CompliancePolicy, entry: dict) -> CandidateOrigin:
    """按 PyPI 组织归属或维护者显式官方包表区分官方与社区来源。"""
    org = entry.get("publisher_organization")
    if isinstance(org, str) and org.strip().lower() in policy.official_organizations:
        return "official"
    if package_key(entry["package_name"]) in policy.official_packages:
        return "official"
    return "community"


def resolve_wheel_target_platforms(filename: str) -> tuple[str, ...]:
    """用 packaging.tags 解析 wheel 受支持目标 (OS, 架构)；无匹配返回空元组。"""
    try:
        _, _, _, tags = parse_wheel_filename(filename)
    except ValueError:
        return ()

    tag_set = frozenset(tags)
    targets: set[str] = set()
    if tag_set & _PURE_ANY_TAGS:
        targets.update(_PURE_WHEEL_TARGETS)
    for target in _ALL_TARGETS:
        if any(tag.platform != "any" and tag in _TARGET_TAG_SETS[target] for tag in tag_set):
            targets.add(target)
    return tuple(target for target in _ALL_TARGETS if target in targets)


def select_target_wheels(payload: dict, entry: dict) -> list[WheelSpec]:
    """筛选目标版本全部未撤回的 bdist_wheel，严格校验元数据完整性、下载域与 SHA-256。"""
    files = payload.get("urls")
    if not isinstance(files, list):
        raise ValueError("PyPI response missing urls list")
    target_pkg = package_key(entry["package_name"])
    target_ver = Version(entry["version"])
    seen_specs: dict[str, WheelSpec] = {}
    for item in files:
        if not isinstance(item, dict):
            raise ValueError("invalid PyPI urls entry")
        filename = item.get("filename")
        packagetype = item.get("packagetype")
        if packagetype != "bdist_wheel":
            if isinstance(filename, str) and filename.lower().endswith(".whl"):
                raise ValueError(
                    f"wheel file {filename!r} has unexpected packagetype {packagetype!r}"
                )
            continue
        if "yanked" not in item or type(item["yanked"]) is not bool:
            raise ValueError("missing or non-boolean yanked flag in PyPI wheel metadata")
        if item["yanked"]:
            continue
        if (
            not isinstance(filename, str)
            or not filename
            or "/" in filename
            or "\\" in filename
            or ".." in filename
            or any(ord(char) < 32 or ord(char) == 127 for char in filename)
        ):
            raise ValueError(f"invalid wheel filename: {filename!r}")
        try:
            name, version, _, _ = parse_wheel_filename(filename)
        except ValueError:
            raise ValueError(f"malformed wheel filename: {filename!r}") from None
        if name != target_pkg or version != target_ver:
            raise ValueError(f"wheel {filename!r} does not match target {target_pkg}=={target_ver}")
        url = item.get("url")
        digests = item.get("digests")
        digest = digests.get("sha256") if isinstance(digests, dict) else None
        if not isinstance(url, str) or not isinstance(digest, str):
            raise ValueError(f"missing wheel URL or SHA-256 for {filename}")
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https"
            or parsed.netloc != "files.pythonhosted.org"
            or parsed.query
            or parsed.fragment
            or not parsed.path.startswith("/packages/")
            or parsed.path.rsplit("/", 1)[-1] != filename
            or not _SHA256_RE.fullmatch(digest)
        ):
            raise ValueError(f"invalid PyPI wheel URL or SHA-256 for {filename}")
        spec = WheelSpec(filename=filename, url=url, sha256=digest)
        existing = seen_specs.get(filename)
        if existing is not None:
            if existing != spec:
                raise ValueError(f"conflicting duplicate wheel metadata for {filename}")
            continue
        seen_specs[filename] = spec
    if len(seen_specs) > _MAX_WHEELS_PER_PACKAGE:
        raise ValueError(
            f"too many wheels for package {target_pkg} "
            f"({len(seen_specs)} > {_MAX_WHEELS_PER_PACKAGE})"
        )
    return sorted(seen_specs.values(), key=lambda spec: spec.filename)


def _validate_wheel_archive(path: Path, filename: str) -> None:
    """在交给宿主解压扫描前，按成员数、声明体积与实际流式解压字节数校验，防止伪造头 ZIP 炸弹。"""
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if len(infos) > _MAX_WHEEL_MEMBERS:
                raise ValueError(
                    f"wheel {filename} has too many members ({len(infos)} > {_MAX_WHEEL_MEMBERS})"
                )
            declared_total = sum(max(0, info.file_size) for info in infos)
            if declared_total > _MAX_WHEEL_UNCOMPRESSED_BYTES:
                raise ValueError(
                    f"wheel {filename} uncompressed size exceeds limit "
                    f"({declared_total} > {_MAX_WHEEL_UNCOMPRESSED_BYTES})"
                )
            actual_total = 0
            for info in infos:
                with archive.open(info) as member:
                    while chunk := member.read(65536):
                        actual_total += len(chunk)
                        if actual_total > _MAX_WHEEL_UNCOMPRESSED_BYTES:
                            raise ValueError(
                                f"wheel {filename} actual uncompressed size exceeds limit "
                                f"({_MAX_WHEEL_UNCOMPRESSED_BYTES} bytes)"
                            )
    except (zipfile.BadZipFile, RuntimeError, zlib.error) as exc:
        raise ValueError(f"wheel {filename} is not a valid zip archive: {exc}") from exc


def download_verified_wheels(
    wheels: list[WheelSpec],
    dest_dir: Path,
    *,
    fetch=get_bytes,
    deadline: float | None = None,
    on_downloaded: Callable[[str], None] | None = None,
) -> list[VerifiedWheel]:
    """逐一下载目标 wheel 并复算 SHA-256 与归档限额，防止文件被篡改、截断或超限。"""
    verified: list[VerifiedWheel] = []
    total_bytes = 0
    for spec in wheels:
        timeout = 30.0
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError(
                    f"compliance time budget exceeded before downloading {spec.filename}"
                )
            timeout = min(timeout, remaining)
        try:
            content = fetch(
                spec.url, limit=_MAX_WHEEL_BYTES, timeout=timeout, allow_redirects=False
            )
        except (HTTPException, EOFError, OSError) as exc:
            raise ValueError(f"failed to download wheel {spec.filename}: {exc}") from exc
        total_bytes += len(content)
        if total_bytes > _MAX_PACKAGE_WHEEL_BYTES:
            raise ValueError(
                f"total wheel size exceeds limit ({_MAX_PACKAGE_WHEEL_BYTES} bytes) "
                f"at {spec.filename}"
            )
        actual = hashlib.sha256(content).hexdigest()
        if actual != spec.sha256:
            raise ValueError(f"PyPI wheel SHA-256 mismatch for {spec.filename}")
        target = Path(os.path.abspath(dest_dir / spec.filename))
        target.write_bytes(content)
        _validate_wheel_archive(target, spec.filename)
        if on_downloaded is not None:
            on_downloaded(spec.filename)
        verified.append(VerifiedWheel(filename=spec.filename, sha256=actual, path=target))
    return verified


def abspath_no_symlink(executable: Path) -> str:
    """将解释器路径转为绝对路径但不跟随符号链接，确保 Python 正确识别 .venv。"""
    raw = str(executable)
    if executable.is_absolute() or "/" in raw or "\\" in raw or executable.exists():
        return os.path.abspath(raw)
    return raw


def _sanitized_subprocess_env() -> dict[str, str]:
    env = {
        key: value for key, value in os.environ.items() if key not in _STRIPPED_SUBPROCESS_ENV_VARS
    }
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run_host_compliance_check(
    *,
    host_repo: Path,
    host_python: Path,
    wheels: list[VerifiedWheel],
    candidate_origin: CandidateOrigin,
    policy: CompliancePolicy,
    allowlisted: list[AllowArtifact],
    target_platform: str | None = None,
    timeout: float = _DEFAULT_SUBPROCESS_TIMEOUT,
) -> dict:
    """调用固定提交宿主的 plugin_compliance_check.py 按目标平台对实包 wheel 复跑。"""
    resolved_repo = Path(os.path.abspath(host_repo))
    resolved_python = abspath_no_symlink(host_python)
    script = resolved_repo / "scripts" / "plugin_compliance_check.py"
    if not script.is_file():
        raise ValueError(f"host compliance script not found: {script}")
    target_python = resolve_target_python_version(resolved_repo)
    cmd = [
        resolved_python,
        "-B",
        "-s",
        str(script),
        *(os.path.abspath(w.path) for w in wheels),
        "--mode",
        "pr-ci",
        "--candidate-origin",
        candidate_origin,
        "--enforcement",
        policy.enforcement,
        "--python-version",
        target_python,
        "--expected-wheels",
        str(len(wheels)),
        "--require-non-empty",
        "--json",
    ]
    if target_platform is not None:
        cmd.extend(["--target-platform", target_platform])
    if policy.release_mode:
        cmd.append("--release")
    for item in allowlisted:
        cmd.extend(["--allow-artifact", item.sha256, item.reason])

    proc = subprocess.run(
        cmd,
        cwd=resolved_repo,
        env=_sanitized_subprocess_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if proc.returncode not in (0, 1):
        stderr = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or ["unknown error"]
        raise ValueError(f"host checker exited {proc.returncode}: {stderr[0]}")
    try:
        report = load_json_strict(proc.stdout)
    except ValueError as exc:
        raise ValueError(f"host checker returned invalid JSON: {exc}") from exc
    if not isinstance(report, dict):
        raise ValueError("host checker report must be a JSON object")
    tool_error = report.get("tool_error")
    blocked = report.get("blocked")
    if type(tool_error) is not bool or type(blocked) is not bool:
        raise ValueError("host checker report missing boolean tool_error/blocked fields")
    if tool_error:
        raise ValueError("host checker reported tool_error with exit code 0/1")
    expected_rc = 1 if blocked else 0
    if proc.returncode != expected_rc:
        raise ValueError(
            f"host checker exit code {proc.returncode} contradicts blocked={blocked!r}"
        )
    return report


def _validate_host_report(
    report: object,
    *,
    policy: CompliancePolicy,
    wheel: VerifiedWheel,
    entry: dict,
    origin: CandidateOrigin,
) -> dict[str, object]:
    """严格校验宿主报告结构、提交身份、单件 provenance 与阻断一致性，防止假绿证据。"""
    if not isinstance(report, dict):
        raise ValueError("host checker report must be a JSON object")
    tool_error = report.get("tool_error")
    blocked = report.get("blocked")
    if type(tool_error) is not bool:
        raise ValueError("host checker report missing boolean tool_error")
    if tool_error:
        raise ValueError(f"host checker reported tool_error for {wheel.filename}")
    if type(blocked) is not bool:
        raise ValueError("host checker report missing boolean blocked")

    reported_commit = report.get("host_commit")
    if reported_commit != policy.host_commit:
        raise ValueError(
            f"host checker commit mismatch: expected {policy.host_commit}, got {reported_commit!r}"
        )

    reported_origin = report.get("candidate_origin")
    if reported_origin != origin:
        raise ValueError(
            f"host checker candidate_origin mismatch: expected {origin!r}, got {reported_origin!r}"
        )

    reported_enforcement = report.get("enforcement_mode")
    if reported_enforcement != policy.enforcement:
        raise ValueError(
            f"host checker enforcement_mode mismatch: expected {policy.enforcement!r}, "
            f"got {reported_enforcement!r}"
        )

    host_core_version = report.get("host_core_version")
    if not isinstance(host_core_version, str) or not host_core_version.strip():
        raise ValueError("host checker report missing host_core_version")
    try:
        Version(host_core_version)
    except InvalidVersion:
        raise ValueError(
            f"host checker host_core_version is invalid: {host_core_version!r}"
        ) from None

    stage_status = report.get("stage_status")
    if not isinstance(stage_status, dict):
        raise ValueError("host checker report missing stage_status object")
    static_status = stage_status.get("static")
    if static_status not in {"PASS", "FAIL"}:
        raise ValueError(
            f"host checker static stage status must be PASS or FAIL, got {static_status!r}"
        )

    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("host checker report findings must be a list")
    has_blocking = False
    for item in findings:
        if not isinstance(item, dict):
            raise ValueError("host checker finding must be an object")
        rule = item.get("rule")
        severity = item.get("severity")
        error_msg = item.get("error")
        exempted = item.get("exempted", False)
        finding_tool_error = item.get("tool_error", False)
        if not isinstance(rule, str) or not rule.strip():
            raise ValueError("host checker finding missing string rule")
        if not isinstance(severity, str) or severity not in _VALID_SEVERITIES:
            raise ValueError(f"host checker finding has invalid severity: {severity!r}")
        if not isinstance(error_msg, str):
            raise ValueError("host checker finding error must be a string")
        if type(exempted) is not bool:
            raise ValueError(f"host checker finding exempted must be boolean, got {exempted!r}")
        if type(finding_tool_error) is not bool or finding_tool_error:
            raise ValueError("host checker finding reported tool_error")
        if not exempted and severity in {"BLOCKER", "ERROR"}:
            has_blocking = True

    provenance = report.get("provenance")
    if (
        not isinstance(provenance, list)
        or len(provenance) != 1
        or not isinstance(provenance[0], dict)
    ):
        raise ValueError(
            f"host checker provenance must contain exactly 1 item for {wheel.filename}"
        )
    prov = provenance[0]
    if prov.get("wheel_sha256") != wheel.sha256:
        raise ValueError(f"host checker provenance SHA-256 mismatch for {wheel.filename}")
    prov_path = prov.get("path")
    if (
        not isinstance(prov_path, str)
        or PurePosixPath(prov_path.replace("\\", "/")).name != wheel.filename
    ):
        raise ValueError(f"host checker provenance filename mismatch for {wheel.filename}")

    rule_coverage = report.get("rule_coverage")
    if not isinstance(rule_coverage, dict):
        raise ValueError("host checker report missing rule_coverage object")

    if policy.enforcement != "shadow":
        if (static_status == "FAIL" or has_blocking) and not blocked:
            raise ValueError(
                f"host checker report inconsistent for {wheel.filename}: "
                "static=FAIL or blocking findings with blocked=False"
            )
        if blocked and static_status == "PASS" and not has_blocking:
            raise ValueError(
                f"host checker report inconsistent for {wheel.filename}: "
                "blocked=True with static=PASS and no blocking findings"
            )

    prov_plugin_id = prov.get("plugin_id")
    prov_pkg = prov.get("package_name")
    prov_ver = prov.get("version")
    if static_status == "PASS":
        # 仅共享库（auto-mas-library）或缺失/不匹配插件标识的 wheel 绝不可在市场签成通过。
        if not isinstance(prov_plugin_id, str) or prov_plugin_id != entry["plugin_name"]:
            raise _WheelIdentityMismatchError(
                f"wheel {wheel.filename} 内部插件标识为 {prov_plugin_id!r}，"
                f"与目录声明 {entry['plugin_name']!r} 不一致（可能仅声明了 auto-mas-library）"
            )
        if not isinstance(prov_pkg, str) or package_key(prov_pkg) != package_key(
            entry["package_name"]
        ):
            raise _WheelIdentityMismatchError(
                f"wheel {wheel.filename} 内部包名为 {prov_pkg!r}，"
                f"与目录声明 {entry['package_name']!r} 不一致"
            )
        if not isinstance(prov_ver, str):
            raise _WheelIdentityMismatchError(f"wheel {wheel.filename} 缺少有效内部版本号")
        try:
            if Version(prov_ver) != Version(entry["version"]):
                raise _WheelIdentityMismatchError(
                    f"wheel {wheel.filename} 内部版本为 {prov_ver!r}，"
                    f"与目录声明 {entry['version']!r} 不一致"
                )
        except InvalidVersion:
            raise _WheelIdentityMismatchError(
                f"wheel {wheel.filename} 内部版本号格式无效: {prov_ver!r}"
            ) from None
        if rule_coverage.get("BASE-S01") != "PASS" or rule_coverage.get("BASE-S14") != "PASS":
            raise ValueError(
                f"host checker PASS report missing required BASE-S01/BASE-S14 PASS coverage "
                f"for {wheel.filename}"
            )
        if any(status in {"FAIL", "tool_error"} for status in rule_coverage.values()):
            raise ValueError(
                f"host checker PASS report contains FAIL/tool_error in rule_coverage "
                f"for {wheel.filename}"
            )
    else:
        if prov_plugin_id is not None and prov_plugin_id != entry["plugin_name"]:
            raise _WheelIdentityMismatchError(
                f"wheel {wheel.filename} 内部插件标识为 {prov_plugin_id!r}，"
                f"与目录声明 {entry['plugin_name']!r} 不一致"
            )
        if prov_pkg is not None and (
            not isinstance(prov_pkg, str)
            or package_key(prov_pkg) != package_key(entry["package_name"])
        ):
            raise _WheelIdentityMismatchError(
                f"wheel {wheel.filename} 内部包名为 {prov_pkg!r}，"
                f"与目录声明 {entry['package_name']!r} 不一致"
            )
        if prov_ver is not None:
            if not isinstance(prov_ver, str):
                raise _WheelIdentityMismatchError(f"wheel {wheel.filename} 内部版本号无效")
            try:
                if Version(prov_ver) != Version(entry["version"]):
                    raise _WheelIdentityMismatchError(
                        f"wheel {wheel.filename} 内部版本为 {prov_ver!r}，"
                        f"与目录声明 {entry['version']!r} 不一致"
                    )
            except InvalidVersion:
                raise _WheelIdentityMismatchError(
                    f"wheel {wheel.filename} 内部版本号无效: {prov_ver!r}"
                ) from None

    return {
        "blocked": blocked,
        "static_status": static_status,
        "host_core_version": host_core_version,
        "findings": findings,
        "has_blocking": has_blocking,
        "rule_coverage": dict(rule_coverage),
    }


def _finding_dedup_key(item: dict) -> str:
    return json.dumps(
        [
            item.get("rule"),
            item.get("category"),
            item.get("file"),
            item.get("line"),
            item.get("error"),
            item.get("severity"),
            item.get("exempted"),
        ],
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )


def _blocking_rules_for(findings: list[dict]) -> tuple[str, ...]:
    return tuple(
        sorted(
            {
                str(item["rule"])
                for item in findings
                if isinstance(item.get("rule"), str)
                and item.get("exempted", False) is False
                and item.get("severity") in {"BLOCKER", "ERROR"}
            }
        )
    )


def _wheel_summary(
    specs: list[WheelSpec],
    *,
    downloaded_files: set[str],
    checked_files: set[str],
) -> tuple[dict[str, object], ...]:
    return tuple(
        {
            "filename": spec.filename,
            "sha256": spec.sha256,
            "downloaded": spec.filename in downloaded_files,
            "checked": spec.filename in checked_files,
        }
        for spec in specs
    )


def _error_result(
    *,
    pkg_name: str,
    plugin_name: str,
    version: str,
    origin: CandidateOrigin,
    wheel_summary: tuple[dict[str, object], ...],
    allow_summary: tuple[dict[str, str], ...],
    error: str,
    checked_targets: tuple[str, ...] = (),
    wheel_checks: tuple[dict[str, object], ...] = (),
    host_core_version: str | None = None,
    findings: tuple[dict, ...] = (),
) -> PackageComplianceResult:
    blocking_rules = _blocking_rules_for(list(findings))
    return PackageComplianceResult(
        package_name=pkg_name,
        plugin_name=plugin_name,
        version=version,
        candidate_origin=origin,
        status="error",
        blocked=True,
        tool_error=True,
        wheels=wheel_summary,
        allowlisted_artifacts=allow_summary,
        blocking_rules=blocking_rules,
        findings_count=len(findings),
        findings=findings,
        checked_targets=checked_targets,
        wheel_checks=wheel_checks,
        host_core_version=host_core_version,
        error=error,
    )


def evaluate_package(
    payload: dict,
    entry: dict,
    *,
    policy: CompliancePolicy,
    host_repo: Path,
    host_python: Path | None = None,
    fetch=get_bytes,
    runner: Callable[..., dict] = run_host_compliance_check,
    deadline: float | None = None,
) -> PackageComplianceResult:
    """对单个插件目标版本全部未撤回 wheel 按目标平台逐份复跑并核验宿主 SHA。"""
    pkg_name = entry["package_name"]
    plugin_name = entry["plugin_name"]
    version = entry["version"]
    origin = resolve_candidate_origin(policy, entry)
    repo_path = Path(os.path.abspath(host_repo))
    python_bin = host_python if host_python is not None else Path(sys.executable)

    if deadline is not None and time.monotonic() >= deadline:
        return _error_result(
            pkg_name=pkg_name,
            plugin_name=plugin_name,
            version=version,
            origin=origin,
            wheel_summary=(),
            allow_summary=(),
            error="compliance time budget exceeded",
        )

    try:
        specs = select_target_wheels(payload, entry)
    except ValueError as exc:
        return _error_result(
            pkg_name=pkg_name,
            plugin_name=plugin_name,
            version=version,
            origin=origin,
            wheel_summary=(),
            allow_summary=(),
            error=str(exc),
        )

    if not specs:
        return PackageComplianceResult(
            package_name=pkg_name,
            plugin_name=plugin_name,
            version=version,
            candidate_origin=origin,
            status="fail",
            blocked=True,
            tool_error=False,
            wheels=(),
            allowlisted_artifacts=(),
            blocking_rules=("BASE-S01",),
            findings_count=1,
            findings=(
                {
                    "rule": "BASE-S01",
                    "category": "NO_VERIFIABLE_WHEEL",
                    "severity": "BLOCKER",
                    "error": "目标版本缺少可校验的未撤回 bdist_wheel",
                },
            ),
        )

    allow_map = {item.sha256: item for item in policy.allow_artifacts}
    matched_allows = [allow_map[w.sha256] for w in specs if w.sha256 in allow_map]
    allow_summary = tuple({"sha256": a.sha256, "reason": a.reason} for a in matched_allows)

    all_findings: list[dict] = []
    seen_finding_keys: set[str] = set()
    checked_targets: list[str] = []
    wheel_checks: list[dict[str, object]] = []
    downloaded_files: set[str] = set()
    checked_files: set[str] = set()
    host_core_version: str | None = None
    any_blocked = False
    any_failed = False

    def _record_findings(items: list[dict]) -> None:
        for item in items:
            dedup_key = _finding_dedup_key(item)
            if dedup_key not in seen_finding_keys:
                seen_finding_keys.add(dedup_key)
                all_findings.append(item)

    try:
        with tempfile.TemporaryDirectory(prefix="mas-market-check-") as temp_root:
            verified = download_verified_wheels(
                specs,
                Path(temp_root),
                fetch=fetch,
                deadline=deadline,
                on_downloaded=downloaded_files.add,
            )
            for wheel in verified:
                wheel_allows = [allow_map[wheel.sha256]] if wheel.sha256 in allow_map else []
                supported_targets = resolve_wheel_target_platforms(wheel.filename)
                if not supported_targets:
                    unsupported_finding = {
                        "rule": "BASE-S03",
                        "category": "WHEEL_TAG_INCOMPATIBLE",
                        "severity": "BLOCKER",
                        "file": wheel.filename,
                        "error": (
                            f"wheel {wheel.filename} 标签不匹配任何受支持的宿主目标平台 "
                            f"（Python {_TARGET_PY_VERSION[0]}.{_TARGET_PY_VERSION[1]}）"
                        ),
                        "exempted": False,
                    }
                    any_blocked = True
                    any_failed = True
                    _record_findings([unsupported_finding])
                    wheel_checks.append(
                        {
                            "filename": wheel.filename,
                            "sha256": wheel.sha256,
                            "target_platform": None,
                            "supported_target": False,
                            "status": "fail",
                            "blocked": True,
                            "static_status": "FAIL",
                            "findings_count": 1,
                            "blocking_rules": ["BASE-S03"],
                            "findings": [unsupported_finding],
                        }
                    )
                    checked_files.add(wheel.filename)
                    continue

                for target_platform in supported_targets:
                    run_kwargs: dict[str, object] = {
                        "host_repo": repo_path,
                        "host_python": python_bin,
                        "wheels": [wheel],
                        "candidate_origin": origin,
                        "policy": policy,
                        "allowlisted": wheel_allows,
                        "target_platform": target_platform,
                    }
                    if deadline is not None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise ValueError(
                                f"compliance time budget exceeded before checking {wheel.filename} "
                                f"({target_platform})"
                            )
                        if runner is run_host_compliance_check:
                            run_kwargs["timeout"] = min(_DEFAULT_SUBPROCESS_TIMEOUT, remaining)
                    try:
                        report = runner(**run_kwargs)
                        validated = _validate_host_report(
                            report,
                            policy=policy,
                            wheel=wheel,
                            entry=entry,
                            origin=origin,
                        )
                    except _WheelIdentityMismatchError as exc:
                        identity_finding = {
                            "rule": "BASE-S01",
                            "category": "WHEEL_PLUGIN_IDENTITY_MISMATCH",
                            "severity": "BLOCKER",
                            "file": wheel.filename,
                            "error": str(exc),
                            "exempted": False,
                        }
                        any_blocked = True
                        any_failed = True
                        _record_findings([identity_finding])
                        wheel_checks.append(
                            {
                                "filename": wheel.filename,
                                "sha256": wheel.sha256,
                                "target_platform": target_platform,
                                "supported_target": True,
                                "status": "fail",
                                "blocked": True,
                                "static_status": "FAIL",
                                "findings_count": 1,
                                "blocking_rules": ["BASE-S01"],
                                "findings": [identity_finding],
                            }
                        )
                        if target_platform not in checked_targets:
                            checked_targets.append(target_platform)
                        continue
                    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as exc:
                        wheel_checks.append(
                            {
                                "filename": wheel.filename,
                                "sha256": wheel.sha256,
                                "target_platform": target_platform,
                                "supported_target": True,
                                "status": "error",
                                "error": str(exc),
                            }
                        )
                        return _error_result(
                            pkg_name=pkg_name,
                            plugin_name=plugin_name,
                            version=version,
                            origin=origin,
                            wheel_summary=_wheel_summary(
                                specs,
                                downloaded_files=downloaded_files,
                                checked_files=checked_files,
                            ),
                            allow_summary=allow_summary,
                            checked_targets=tuple(checked_targets),
                            wheel_checks=tuple(wheel_checks),
                            host_core_version=host_core_version,
                            findings=tuple(all_findings),
                            error=str(exc),
                        )

                    core_ver = str(validated["host_core_version"])
                    if host_core_version is None:
                        host_core_version = core_ver
                    elif host_core_version != core_ver:
                        mismatch_err = (
                            f"host_core_version mismatch across checks: "
                            f"{host_core_version!r} vs {core_ver!r}"
                        )
                        wheel_checks.append(
                            {
                                "filename": wheel.filename,
                                "sha256": wheel.sha256,
                                "target_platform": target_platform,
                                "supported_target": True,
                                "status": "error",
                                "error": mismatch_err,
                            }
                        )
                        return _error_result(
                            pkg_name=pkg_name,
                            plugin_name=plugin_name,
                            version=version,
                            origin=origin,
                            wheel_summary=_wheel_summary(
                                specs,
                                downloaded_files=downloaded_files,
                                checked_files=checked_files,
                            ),
                            allow_summary=allow_summary,
                            checked_targets=tuple(checked_targets),
                            wheel_checks=tuple(wheel_checks),
                            host_core_version=host_core_version,
                            findings=tuple(all_findings),
                            error=mismatch_err,
                        )

                    if target_platform not in checked_targets:
                        checked_targets.append(target_platform)

                    findings = validated["findings"]
                    assert isinstance(findings, list)
                    check_blocking_rules = _blocking_rules_for(findings)
                    check_blocked = bool(validated["blocked"])
                    check_static = str(validated["static_status"])
                    check_failed = (
                        check_blocked or check_static == "FAIL" or bool(validated["has_blocking"])
                    )
                    if check_blocked:
                        any_blocked = True
                    if check_failed:
                        any_failed = True

                    wheel_checks.append(
                        {
                            "filename": wheel.filename,
                            "sha256": wheel.sha256,
                            "target_platform": target_platform,
                            "supported_target": True,
                            "status": "fail" if check_failed else "pass",
                            "blocked": check_blocked,
                            "static_status": check_static,
                            "host_core_version": core_ver,
                            "rule_coverage": validated["rule_coverage"],
                            "findings_count": len(findings),
                            "blocking_rules": list(check_blocking_rules),
                            "findings": findings,
                        }
                    )
                    _record_findings(findings)

                checked_files.add(wheel.filename)
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        return _error_result(
            pkg_name=pkg_name,
            plugin_name=plugin_name,
            version=version,
            origin=origin,
            wheel_summary=_wheel_summary(
                specs,
                downloaded_files=downloaded_files,
                checked_files=checked_files,
            ),
            allow_summary=allow_summary,
            checked_targets=tuple(checked_targets),
            wheel_checks=tuple(wheel_checks),
            host_core_version=host_core_version,
            findings=tuple(all_findings),
            error=str(exc),
        )

    blocking_rules = _blocking_rules_for(all_findings)
    status: Literal["pass", "fail", "error"] = (
        "fail" if (any_blocked or any_failed or bool(blocking_rules)) else "pass"
    )
    return PackageComplianceResult(
        package_name=pkg_name,
        plugin_name=plugin_name,
        version=version,
        candidate_origin=origin,
        status=status,
        blocked=any_blocked,
        tool_error=False,
        wheels=_wheel_summary(
            specs,
            downloaded_files=downloaded_files,
            checked_files=checked_files,
        ),
        allowlisted_artifacts=allow_summary,
        blocking_rules=blocking_rules,
        findings_count=len(all_findings),
        findings=tuple(all_findings),
        checked_targets=tuple(checked_targets),
        wheel_checks=tuple(wheel_checks),
        host_core_version=host_core_version,
    )


def build_evidence_document(
    policy: CompliancePolicy,
    results: list[PackageComplianceResult],
    *,
    catalog_revision: str,
    generated_at: datetime | None = None,
    target_python_version: str = TARGET_PYTHON_VERSION,
    host_git_verified: bool = False,
) -> dict:
    """生成绑定目录摘要、固定宿主提交与逐文件 wheel SHA-256 的市场合规证据文档。"""
    stamp = generated_at or datetime.now(UTC)
    packages: dict[str, dict] = {}
    for item in sorted(results, key=lambda item: package_key(item.package_name)):
        key = package_key(item.package_name)
        if key in packages:
            raise ValueError(f"duplicate package compliance result for {key}")
        packages[key] = item.to_evidence_entry()
    host_core_versions = sorted(
        {item.host_core_version for item in results if isinstance(item.host_core_version, str)}
    )
    return {
        "schema_version": 1,
        "status": "completed",
        "generated_at": stamp.isoformat(),
        "catalog_revision": catalog_revision,
        "host_repository": policy.host_repository,
        "host_commit": policy.host_commit,
        "host_git_verified": host_git_verified,
        "host_core_versions": host_core_versions,
        "target_python_version": target_python_version,
        "mode": policy.mode,
        "enforcement": policy.enforcement,
        "release_mode": policy.release_mode,
        "sdk_mode": "release_source" if policy.release_mode else "dev_next_beta",
        "check_scope": dict(_CHECK_SCOPE),
        "summary": {
            "checked": len(results),
            "passed": sum(1 for item in results if item.status == "pass"),
            "failed": sum(1 for item in results if item.status == "fail"),
            "errors": sum(1 for item in results if item.status == "error"),
        },
        "packages": packages,
    }


def build_not_run_evidence_document(
    policy: CompliancePolicy,
    *,
    catalog_revision: str,
    reason: str,
    generated_at: datetime | None = None,
    target_python_version: str = TARGET_PYTHON_VERSION,
    host_git_verified: bool = False,
) -> dict:
    """生成合规检查未运行（宿主准备失败等）时的观察证据，绝不将任何包记为通过。"""
    stamp = generated_at or datetime.now(UTC)
    return {
        "schema_version": 1,
        "status": "not_run",
        "reason": reason,
        "generated_at": stamp.isoformat(),
        "catalog_revision": catalog_revision,
        "host_repository": policy.host_repository,
        "host_commit": policy.host_commit,
        "host_git_verified": host_git_verified,
        "host_core_versions": [],
        "target_python_version": target_python_version,
        "mode": policy.mode,
        "enforcement": policy.enforcement,
        "release_mode": policy.release_mode,
        "sdk_mode": "release_source" if policy.release_mode else "dev_next_beta",
        "check_scope": dict(_CHECK_SCOPE),
        "summary": {
            "checked": 0,
            "passed": 0,
            "failed": 0,
            "errors": 0,
        },
        "packages": {},
    }
