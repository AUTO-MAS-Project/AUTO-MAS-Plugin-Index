"""市场侧按固定宿主规则与实际 wheel SHA-256 独立复跑并签发合规证据。"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from http.client import HTTPException
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from packaging.tags import Tag, compatible_tags, cpython_tags, mac_platforms
from packaging.utils import parse_wheel_filename
from packaging.version import Version

from .http import get_bytes
from .protocol import package_key

ComplianceMode = Literal["off", "report", "enforce"]
EnforcementMode = Literal["shadow", "enforce-new", "enforce-strict"]
CandidateOrigin = Literal["official", "community"]

_MAX_WHEEL_BYTES = 32 * 1024 * 1024
_HOST_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_VALID_MODES = frozenset({"off", "report", "enforce"})
_VALID_ENFORCEMENTS = frozenset({"shadow", "enforce-new", "enforce-strict"})
TARGET_PYTHON_VERSION = "3.12"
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
        if mode not in _VALID_MODES:
            raise ValueError("compliance mode must be off, report, or enforce")
        if enforcement not in _VALID_ENFORCEMENTS:
            raise ValueError(
                "compliance enforcement must be shadow, enforce-new, or enforce-strict"
            )
        if type(release_mode) is not bool:
            raise ValueError("compliance release_mode must be a boolean")

        raw_orgs = raw.get("official_organizations", [])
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
        for item in raw_allows:
            if not isinstance(item, dict):
                raise ValueError("each allow_artifacts entry must be an object")
            digest = item.get("sha256")
            reason = item.get("reason")
            if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest.lower()):
                raise ValueError("allow_artifacts sha256 must be a 64-char hex digest")
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError("allow_artifacts reason must be a nonempty string")
            allow_list.append(AllowArtifact(sha256=digest.lower(), reason=reason.strip()))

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
    """已下载并校验完 SHA-256 的本地 wheel 文件。"""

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
    wheels: tuple[dict[str, str], ...]
    allowlisted_artifacts: tuple[dict[str, str], ...]
    blocking_rules: tuple[str, ...]
    findings_count: int
    findings: tuple[dict, ...]
    checked_targets: tuple[str, ...] = ()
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
            "allowlisted_artifacts": list(self.allowlisted_artifacts),
            "findings_count": self.findings_count,
            "blocking_rules": list(self.blocking_rules),
            "findings": list(self.findings),
        }
        if self.error is not None:
            entry["error"] = self.error
        return entry


def resolve_candidate_origin(policy: CompliancePolicy, entry: dict) -> CandidateOrigin:
    """按 PyPI 组织归属或维护者显式官方包表区分官方与社区来源。"""
    org = entry.get("publisher_organization")
    if isinstance(org, str) and org.strip().lower() in policy.official_organizations:
        return "official"
    if package_key(entry["package_name"]) in policy.official_packages:
        return "official"
    return "community"


def resolve_wheel_target_platforms(filename: str) -> tuple[str, ...]:
    """用 packaging.tags 解析 wheel 受支持目标 (OS, 架构)；无匹配返回空元组由宿主阻断。"""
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
    """筛选目标版本全部未撤回的 bdist_wheel，并严格校验 PyPI 下载域与 SHA-256。"""
    files = payload.get("urls")
    if not isinstance(files, list):
        return []
    target_pkg = package_key(entry["package_name"])
    target_ver = Version(entry["version"])
    selected: list[WheelSpec] = []
    seen_names: set[str] = set()
    for item in files:
        if not isinstance(item, dict) or item.get("packagetype") != "bdist_wheel":
            continue
        if item.get("yanked") or not isinstance(filename := item.get("filename"), str):
            continue
        if "/" in filename or "\\" in filename or filename in seen_names:
            continue
        try:
            name, version, _, _ = parse_wheel_filename(filename)
        except ValueError:
            continue
        if name != target_pkg or version != target_ver:
            continue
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
            or not _SHA256_RE.fullmatch(digest)
        ):
            raise ValueError(f"invalid PyPI wheel URL or SHA-256 for {filename}")
        seen_names.add(filename)
        selected.append(WheelSpec(filename=filename, url=url, sha256=digest))
    return sorted(selected, key=lambda spec: spec.filename)


def download_verified_wheels(
    wheels: list[WheelSpec],
    dest_dir: Path,
    *,
    fetch=get_bytes,
) -> list[VerifiedWheel]:
    """逐一下载目标 wheel 并复算 SHA-256，防止文件被篡改或截断。"""
    verified: list[VerifiedWheel] = []
    for spec in wheels:
        try:
            content = fetch(spec.url, limit=_MAX_WHEEL_BYTES, timeout=30, allow_redirects=False)
        except (HTTPException, EOFError, OSError) as exc:
            raise ValueError(f"failed to download wheel {spec.filename}: {exc}") from exc
        actual = hashlib.sha256(content).hexdigest()
        if actual != spec.sha256:
            raise ValueError(f"PyPI wheel SHA-256 mismatch for {spec.filename}")
        target = Path(os.path.abspath(dest_dir / spec.filename))
        target.write_bytes(content)
        verified.append(VerifiedWheel(filename=spec.filename, sha256=actual, path=target))
    return verified


def abspath_no_symlink(executable: Path) -> str:
    """将解释器路径转为绝对路径但不跟随符号链接，确保 Python 正确识别 .venv。"""
    raw = str(executable)
    if executable.is_absolute() or "/" in raw or "\\" in raw or executable.exists():
        return os.path.abspath(raw)
    return raw


def run_host_compliance_check(
    *,
    host_repo: Path,
    host_python: Path,
    wheels: list[VerifiedWheel],
    candidate_origin: CandidateOrigin,
    policy: CompliancePolicy,
    allowlisted: list[AllowArtifact],
    target_platform: str | None = None,
    timeout: float = 180.0,
) -> dict:
    """调用固定提交宿主的 plugin_compliance_check.py 按目标平台对实包 wheel 复跑。"""
    resolved_repo = Path(os.path.abspath(host_repo))
    resolved_python = abspath_no_symlink(host_python)
    script = resolved_repo / "scripts" / "plugin_compliance_check.py"
    if not script.is_file():
        raise ValueError(f"host compliance script not found: {script}")
    cmd = [
        resolved_python,
        "-B",
        str(script),
        *(os.path.abspath(w.path) for w in wheels),
        "--mode",
        "pr-ci",
        "--candidate-origin",
        candidate_origin,
        "--enforcement",
        policy.enforcement,
        "--python-version",
        TARGET_PYTHON_VERSION,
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
        report = json.loads(proc.stdout)
    except ValueError as exc:
        raise ValueError(f"host checker returned invalid JSON: {exc}") from exc
    if not isinstance(report, dict):
        raise ValueError("host checker report must be a JSON object")
    return report


def _error_result(
    *,
    pkg_name: str,
    plugin_name: str,
    version: str,
    origin: CandidateOrigin,
    wheel_summary: tuple[dict[str, str], ...],
    allow_summary: tuple[dict[str, str], ...],
    error: str,
    checked_targets: tuple[str, ...] = (),
) -> PackageComplianceResult:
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
        blocking_rules=(),
        findings_count=0,
        findings=(),
        checked_targets=checked_targets,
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
) -> PackageComplianceResult:
    """对单个插件目标版本全部未撤回 wheel 按目标平台逐份复跑并核验宿主 SHA。"""
    pkg_name = entry["package_name"]
    plugin_name = entry["plugin_name"]
    version = entry["version"]
    origin = resolve_candidate_origin(policy, entry)
    repo_path = Path(os.path.abspath(host_repo))
    python_bin = host_python if host_python is not None else Path(sys.executable)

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

    wheel_summary = tuple({"filename": w.filename, "sha256": w.sha256} for w in specs)
    allow_map = {item.sha256: item for item in policy.allow_artifacts}
    matched_allows = [allow_map[w.sha256] for w in specs if w.sha256 in allow_map]
    allow_summary = tuple({"sha256": a.sha256, "reason": a.reason} for a in matched_allows)

    all_findings: list[dict] = []
    seen_finding_keys: set[tuple] = set()
    checked_targets: list[str] = []
    any_blocked = False
    try:
        with tempfile.TemporaryDirectory(prefix="mas-market-check-") as temp_root:
            verified = download_verified_wheels(specs, Path(temp_root), fetch=fetch)
            for wheel in verified:
                wheel_allows = [allow_map[wheel.sha256]] if wheel.sha256 in allow_map else []
                targets = resolve_wheel_target_platforms(wheel.filename) or ("linux_x86_64",)
                for target_platform in targets:
                    if target_platform not in checked_targets:
                        checked_targets.append(target_platform)
                    report = runner(
                        host_repo=repo_path,
                        host_python=python_bin,
                        wheels=[wheel],
                        candidate_origin=origin,
                        policy=policy,
                        allowlisted=wheel_allows,
                        target_platform=target_platform,
                    )
                    if bool(report.get("tool_error", False)):
                        return _error_result(
                            pkg_name=pkg_name,
                            plugin_name=plugin_name,
                            version=version,
                            origin=origin,
                            wheel_summary=wheel_summary,
                            allow_summary=allow_summary,
                            checked_targets=tuple(checked_targets),
                            error=(
                                f"host checker reported tool_error for {wheel.filename} "
                                f"({target_platform})"
                            ),
                        )
                    reported_commit = report.get("host_commit")
                    if reported_commit != policy.host_commit:
                        return _error_result(
                            pkg_name=pkg_name,
                            plugin_name=plugin_name,
                            version=version,
                            origin=origin,
                            wheel_summary=wheel_summary,
                            allow_summary=allow_summary,
                            checked_targets=tuple(checked_targets),
                            error=(
                                f"host checker commit mismatch: expected {policy.host_commit}, "
                                f"got {reported_commit!r}"
                            ),
                        )
                    provenance = report.get("provenance")
                    reported_digests = {
                        item.get("wheel_sha256")
                        for item in (provenance if isinstance(provenance, list) else [])
                        if isinstance(item, dict) and isinstance(item.get("wheel_sha256"), str)
                    }
                    if reported_digests != {wheel.sha256}:
                        return _error_result(
                            pkg_name=pkg_name,
                            plugin_name=plugin_name,
                            version=version,
                            origin=origin,
                            wheel_summary=wheel_summary,
                            allow_summary=allow_summary,
                            checked_targets=tuple(checked_targets),
                            error=f"host checker provenance SHA-256 mismatch for {wheel.filename}",
                        )

                    for item in report.get("findings") or []:
                        if not isinstance(item, dict):
                            continue
                        dedup_key = (
                            item.get("rule"),
                            item.get("category"),
                            item.get("file"),
                            item.get("line"),
                            item.get("error"),
                            item.get("severity"),
                            item.get("exempted"),
                        )
                        if dedup_key not in seen_finding_keys:
                            seen_finding_keys.add(dedup_key)
                            all_findings.append(item)
                    if bool(report.get("blocked", False)):
                        any_blocked = True
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return _error_result(
            pkg_name=pkg_name,
            plugin_name=plugin_name,
            version=version,
            origin=origin,
            wheel_summary=wheel_summary,
            allow_summary=allow_summary,
            checked_targets=tuple(checked_targets),
            error=str(exc),
        )

    blocking_rules = tuple(
        sorted(
            {
                str(item["rule"])
                for item in all_findings
                if isinstance(item.get("rule"), str)
                and not item.get("exempted", False)
                and item.get("severity") in {"BLOCKER", "ERROR"}
            }
        )
    )
    status: Literal["pass", "fail", "error"] = "fail" if any_blocked else "pass"
    return PackageComplianceResult(
        package_name=pkg_name,
        plugin_name=plugin_name,
        version=version,
        candidate_origin=origin,
        status=status,
        blocked=any_blocked,
        tool_error=False,
        wheels=wheel_summary,
        allowlisted_artifacts=allow_summary,
        blocking_rules=blocking_rules,
        findings_count=len(all_findings),
        findings=tuple(all_findings),
        checked_targets=tuple(checked_targets),
    )


def build_evidence_document(
    policy: CompliancePolicy,
    results: list[PackageComplianceResult],
    *,
    catalog_revision: str,
    generated_at: datetime | None = None,
) -> dict:
    """生成绑定目录摘要、固定宿主提交与逐文件 wheel SHA-256 的市场合规证据文档。"""
    stamp = generated_at or datetime.now(UTC)
    packages = {
        package_key(item.package_name): item.to_evidence_entry()
        for item in sorted(results, key=lambda item: package_key(item.package_name))
    }
    return {
        "schema_version": 1,
        "status": "completed",
        "generated_at": stamp.isoformat(),
        "catalog_revision": catalog_revision,
        "host_repository": policy.host_repository,
        "host_commit": policy.host_commit,
        "mode": policy.mode,
        "enforcement": policy.enforcement,
        "release_mode": policy.release_mode,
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
        "mode": policy.mode,
        "enforcement": policy.enforcement,
        "release_mode": policy.release_mode,
        "summary": {
            "checked": 0,
            "passed": 0,
            "failed": 0,
            "errors": 0,
        },
        "packages": {},
    }
