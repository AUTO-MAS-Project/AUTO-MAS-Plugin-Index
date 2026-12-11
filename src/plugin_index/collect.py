"""直接读取数据站现有目录，采集 PyPI 元信息并生成需要发布的完整结果。"""

import argparse
import base64
import json
import logging
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from functools import partial
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit

from .blacklist import Blacklist, pypi_organization
from .changelog import fetch_markdown, release_notes
from .compliance import (
    TARGET_PYTHON_VERSION,
    CompliancePolicy,
    PackageComplianceResult,
    abspath_no_symlink,
    build_evidence_document,
    build_not_run_evidence_document,
    evaluate_package,
    load_json_strict,
    resolve_candidate_origin,
    resolve_target_python_version,
    verify_host_repo,
)
from .http import get_json
from .icon import fetch_icon
from .metadata import parse_project
from .protocol import (
    MAX_ICON_BYTES,
    build_catalog,
    content_revision,
    package_key,
    rebuild_inputs,
    validate_catalog,
    validate_entries,
    write_document,
)
from .publish import DEFAULT_BASE_URL, PublishError, publish_icon, validate_icon_target

PYPI = "https://pypi.org"
_SIMPLE_JSON = "application/vnd.pypi.simple.v1+json"
_REPORT_COMPLIANCE_BUDGET_SECONDS = 420.0
log = logging.getLogger(__name__)


@dataclass
class _PackageResult:
    name: str
    draft: dict | None = None
    error: str | None = None
    blocked: bool = False
    compliance_rejected: bool = False
    icon: bytes | None = None
    compliance: PackageComplianceResult | None = None


def _validate_evaluator_result(
    raw: object,
    draft: dict,
    policy: CompliancePolicy,
) -> PackageComplianceResult:
    """校验注入或默认合规评估器的返回值身份、来源、状态与非空证据，防止假通过结果混入目录。"""
    if not isinstance(raw, PackageComplianceResult):
        raise TypeError(
            f"compliance evaluator returned {type(raw).__name__}, expected PackageComplianceResult"
        )
    if package_key(raw.package_name) != package_key(draft["package_name"]):
        raise ValueError(
            f"compliance result package mismatch: {raw.package_name!r} != {draft['package_name']!r}"
        )
    if raw.plugin_name != draft["plugin_name"]:
        raise ValueError(
            f"compliance result plugin mismatch: {raw.plugin_name!r} != {draft['plugin_name']!r}"
        )
    if raw.version != draft["version"]:
        raise ValueError(
            f"compliance result version mismatch: {raw.version!r} != {draft['version']!r}"
        )
    expected_origin = resolve_candidate_origin(policy, draft)
    if raw.candidate_origin != expected_origin:
        raise ValueError(
            f"compliance result origin mismatch: {raw.candidate_origin!r} != {expected_origin!r}"
        )
    if raw.status not in {"pass", "fail", "error"}:
        raise ValueError(f"invalid compliance status: {raw.status!r}")
    if type(raw.blocked) is not bool or type(raw.tool_error) is not bool:
        raise ValueError("compliance result blocked/tool_error must be booleans")
    if raw.tool_error and raw.status != "error":
        raise ValueError("compliance result has tool_error=True with non-error status")
    if raw.status == "pass":
        if raw.blocked or raw.tool_error or raw.blocking_rules:
            raise ValueError("compliance result cannot be status='pass' when blocked or failing")
        if not raw.wheels or not raw.wheel_checks or not raw.checked_targets:
            raise ValueError("compliance pass result must include checked wheels and targets")
        if not all(
            isinstance(w, dict) and w.get("checked") is True and isinstance(w.get("sha256"), str)
            for w in raw.wheels
        ):
            raise ValueError("compliance pass result has unchecked wheel entries")
        if not all(
            isinstance(c, dict) and c.get("status") == "pass" and c.get("supported_target") is True
            for c in raw.wheel_checks
        ):
            raise ValueError("compliance pass result has non-passing wheel_checks")
    return raw


def _canonical_output_path(path: Path) -> str:
    """解析父目录符号链接/联接并规范大小写，准确发现不同写法指向的同一输出文件。"""
    resolved_parent = os.path.realpath(os.path.abspath(path.parent))
    return os.path.normcase(os.path.join(resolved_parent, path.name))


def _validate_distinct_output_paths(output: Path, report: Path, compliance_output: Path) -> None:
    """防止多个输出参数指向同一文件，导致彼此覆盖或清理时误删刚生成的目录/报告。"""
    resolved = [
        _canonical_output_path(output),
        _canonical_output_path(report),
        _canonical_output_path(compliance_output),
    ]
    if len(set(resolved)) != 3:
        raise ValueError("--output, --report, and --compliance-output must be distinct paths")


def _cleanup_stale_evidence(path: Path) -> None:
    """仅当旧文件确认为本工具生成的 schema v1 合规证据时才在 off 模式下清理。"""
    if not path.is_file():
        return
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if (
        isinstance(doc, dict)
        and doc.get("schema_version") == 1
        and "host_commit" in doc
        and isinstance(doc.get("packages"), dict)
    ):
        path.unlink(missing_ok=True)


def read_public_catalog(public_url: str, *, get=get_json) -> dict | None:
    """现场读取数据站目录作为唯一比较基准；首次 404 可初始化，其他读取失败阻止覆盖。"""
    if not public_url:
        return None
    parsed = urlsplit(public_url)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ValueError("public URL must be an HTTPS URL without credentials")
    try:
        document = get(public_url, timeout=10)
        if not isinstance(document, dict):
            raise ValueError("invalid catalog envelope")
        return document
    except HTTPError as error:
        if error.code == 404:
            return None
        raise


def _collection_source(raw: dict) -> tuple[dict, str | None]:
    """校验现有线上目录的摘要，剥离内嵌头像供采集比较，保留其他元数据。"""
    plugins = raw.get("plugins")
    if raw.get("schema_version") != 2 or not isinstance(plugins, list):
        return raw, None
    stripped = []
    for entry in plugins:
        icon = entry.get("icon_png") if isinstance(entry, dict) else None
        if (
            isinstance(icon, str)
            and icon.startswith("iVBORw0KGgo")
            and len(icon) <= ((MAX_ICON_BYTES + 2) // 3) * 4
            and len(decoded := base64.b64decode(icon, validate=True)) <= MAX_ICON_BYTES
            and decoded.startswith(b"\x89PNG\r\n\x1a\n")
        ):
            entry = {key: value for key, value in entry.items() if key != "icon_png"}
        stripped.append(entry)
    if stripped == plugins:
        return raw, None
    source_revision, _ = rebuild_inputs(raw)
    entries = validate_entries(stripped)
    previous = {**raw, "plugins": entries, "revision": content_revision(entries)}
    return validate_catalog(previous), source_revision


def discover_packages() -> list[str]:
    """扫描 PyPI 总索引的名称启发候选；最终准入仍由插件声明决定，允许配置补录任意包名。"""
    payload = get_json(
        f"{PYPI}/simple/", limit=128 * 1024 * 1024, timeout=60, content_type=_SIMPLE_JSON
    )
    if not isinstance(payload, dict) or not isinstance(projects := payload.get("projects"), list):
        raise ValueError("PyPI Simple JSON index missing projects list")

    names: set[str] = set()
    for project in projects:
        name = project.get("name") if isinstance(project, dict) else None
        if not isinstance(name, str) or not (name := name.strip()):
            raise ValueError("PyPI Simple JSON index has invalid project name")
        if any(hint in package_key(name) for hint in ("automas", "auto-mas")):
            names.add(name)
    return sorted(names)


def collect(
    *,
    previous: dict | None,
    packages: list[str],
    known_packages: tuple[str, ...] = (),
    blacklist: Blacklist | None = None,
    discover: bool = False,
    preview: bool = False,
    get=get_json,
    discovery=discover_packages,
    fetch_notes=fetch_markdown,
    icon_loader=fetch_icon,
    icon_publisher=None,
    compliance_policy: CompliancePolicy | None = None,
    compliance_evaluator=None,
    compliance_not_run_reason: str | None = None,
    compliance_target_python_version: str = TARGET_PYTHON_VERSION,
    compliance_host_git_verified: bool = False,
    evidence_out: dict | None = None,
    now: datetime | None = None,
) -> tuple[dict, dict]:
    """联合数据站已知包与补录包采集；已知读取失败不发布残缺目录，无变化保留原文档时间。"""
    if preview and icon_publisher is not None:
        raise ValueError("preview mode cannot publish icons")
    if compliance_policy is not None:
        if not isinstance(compliance_policy, CompliancePolicy):
            raise TypeError("compliance_policy must be a CompliancePolicy or None")
        if compliance_policy.mode == "enforce":
            if icon_publisher is not None:
                raise ValueError(
                    "compliance mode 'enforce' is currently preview-only and cannot publish icons"
                )
            if compliance_evaluator is None:
                raise ValueError("compliance evaluator is required when compliance mode is enforce")
    if previous is not None:
        previous = validate_catalog(previous)
    if not isinstance(packages, list) or not all(
        isinstance(name, str) and name.strip() for name in packages
    ):
        raise ValueError("packages config must be a list of nonempty package names")
    configured = {package_key(name) for name in packages}
    prior_entries = {
        package_key(item["package_name"]): item for item in (previous or {}).get("plugins", [])
    }
    known = prior_entries.keys() | {package_key(name) for name in known_packages}
    blacklist = blacklist or Blacklist()
    required = configured | known
    names = required.copy()
    if discover:
        names.update(package_key(name) for name in discovery())
    blocked = names & blacklist.packages
    names -= blocked

    def read(name: str) -> _PackageResult:
        """读取单个包的公开元数据，按项目归属过滤后再校验插件声明。"""
        try:
            payload = get(f"{PYPI}/pypi/{quote(name, safe='')}/json")
            if not isinstance(payload, dict) or not isinstance(payload.get("info"), dict):
                raise ValueError("PyPI response missing info")
            if blacklist.blocks_publisher(payload):
                project_name = payload["info"].get("name")
                if not isinstance(project_name, str) or package_key(project_name) != name:
                    raise ValueError("PyPI package identity mismatch")
                return _PackageResult(name, blocked=True)
            parsed = parse_project(payload)
            if parsed is None:
                if name in required:
                    raise ValueError("known plugin declaration is invalid")
                return _PackageResult(name)
            draft, link = parsed
            if package_key(draft["package_name"]) != name:
                raise ValueError("PyPI package identity mismatch")
            prior = prior_entries.get(name)
            history = (
                prior["changelog"] if prior and prior["plugin_name"] == draft["plugin_name"] else []
            )
            draft["changelog"] = release_notes(link, payload, history, fetch=fetch_notes)
            try:
                organization = pypi_organization(payload)
                if organization is not None:
                    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", organization):
                        raise ValueError("unsupported PyPI organization slug")
                    draft["publisher_organization"] = organization
            except ValueError as error:
                log.warning("Ignoring organization of %s: %s", name, error)
            previous_icon = (
                prior.get("icon_png")
                if prior is not None
                and prior["plugin_name"] == draft["plugin_name"]
                and prior["version"] == draft["version"]
                else None
            )
            icon = None
            if icon_publisher is not None:
                try:
                    icon = icon_loader(payload, draft)
                    previous_icon = None
                except (OSError, ValueError, RuntimeError, TypeError) as error:
                    log.warning("Ignoring icon of %s: %s", name, error)
            if previous_icon is not None:
                draft["icon_png"] = previous_icon
            validate_entries([draft])
            compliance_result = None
            if (
                compliance_policy is not None
                and compliance_policy.mode != "off"
                and compliance_evaluator is not None
            ):
                try:
                    compliance_result = _validate_evaluator_result(
                        compliance_evaluator(payload, draft), draft, compliance_policy
                    )
                except Exception as exc:
                    err_msg = f"unexpected evaluator error: {type(exc).__name__}: {exc}"
                    compliance_result = PackageComplianceResult(
                        package_name=draft["package_name"],
                        plugin_name=draft["plugin_name"],
                        version=draft["version"],
                        candidate_origin=resolve_candidate_origin(compliance_policy, draft),
                        status="error",
                        blocked=True,
                        tool_error=True,
                        wheels=(),
                        allowlisted_artifacts=(),
                        blocking_rules=(),
                        findings_count=0,
                        findings=(),
                        error=err_msg,
                    )
                    log.warning("Compliance evaluator failed for %s: %s", name, err_msg)
                if compliance_policy.mode == "enforce":
                    if compliance_result.status == "error":
                        return _PackageResult(
                            name,
                            error=f"compliance:{compliance_result.error or 'tool_error'}",
                            compliance=compliance_result,
                        )
                    if compliance_result.blocked or compliance_result.status == "fail":
                        return _PackageResult(
                            name,
                            compliance_rejected=True,
                            compliance=compliance_result,
                        )
            return _PackageResult(name, draft=draft, icon=icon, compliance=compliance_result)
        except HTTPError as error:
            if error.code == 404 and name not in configured:
                return _PackageResult(name)
            return _PackageResult(name, error=f"HTTP {error.code}")
        except (OSError, ValueError, TypeError) as error:
            return _PackageResult(name, error=type(error).__name__)

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(read, sorted(names)))
    blocked.update(result.name for result in results if result.blocked)
    compliance_rejected = {result.name for result in results if result.compliance_rejected}
    failures = [(result.name, result.error) for result in results if result.error]
    drafts = [result.draft for result in results if result.draft is not None]
    # 已知插件被封禁或合规拒收时，允许目录合法变空，未知候选失败不妨碍下架。
    if failures and (
        any(name in required for name, _ in failures)
        or (not drafts and not (known & (blocked | compliance_rejected)))
    ):
        raise ValueError(f"catalog incomplete; keep published catalog: {failures}")
    for name, error in failures:
        log.warning("Skipping unknown candidate %s: %s", name, error)
    # 头像发布前先验证目录整体合法（含跨包 plugin_name 唯一性），避免生成非法目录前留下孤立头像。
    if icon_publisher is not None:
        icons: dict[bytes, list[dict]] = {}
        for result in results:
            if result.draft is not None and result.icon is not None:
                icons.setdefault(result.icon, []).append(result.draft)
        if icons:
            build_catalog(drafts, previous=previous, now=now)
            with ThreadPoolExecutor(max_workers=8) as executor:
                for entries, path in zip(
                    icons.values(), executor.map(icon_publisher, icons), strict=True
                ):
                    for entry in entries:
                        entry["icon_png"] = path
    document = build_catalog(drafts, previous=previous, now=now)
    current_entries = {package_key(entry["package_name"]): entry for entry in document["plugins"]}
    removed_icons: dict[str, list[dict[str, str]]] = {}
    for name in sorted(prior_entries.keys() - current_entries.keys()):
        if (icon := prior_entries[name].get("icon_png")) is not None:
            file_path = icon.split("/cover?", 1)[0]
            reason = (
                "blacklisted"
                if name in blocked
                else "compliance_rejected"
                if name in compliance_rejected
                else "removed"
            )
            removed_icons.setdefault(file_path, []).append({"package_name": name, "reason": reason})
    referenced_by: dict[str, list[str]] = {path: [] for path in removed_icons}
    for name, entry in current_entries.items():
        if (icon := entry.get("icon_png")) is not None:
            file_path = icon.split("/cover?", 1)[0]
            if file_path in referenced_by:
                referenced_by[file_path].append(name)
    effective_mode = compliance_policy.mode if compliance_policy is not None else "off"
    is_preview = preview or effective_mode == "enforce"
    report: dict = {
        "changed": previous is None or document["revision"] != previous["revision"],
        "publishable": not is_preview,
        "compliance_mode": effective_mode,
        "checked_packages": len(names),
        "plugins": len(drafts),
        "blocked": sorted(blocked),
        "skipped": failures,
        "catalog_revision": document["revision"],
        "removed_plugin_icons": [
            {"file_path": path, "removed_plugins": plugins, "referenced_by": referenced_by[path]}
            for path, plugins in removed_icons.items()
        ],
    }
    if is_preview:
        report["preview_only"] = True
    if compliance_policy is not None and compliance_policy.mode != "off":
        if compliance_evaluator is None:
            reason = compliance_not_run_reason or "compliance evaluator not configured"
            evidence = build_not_run_evidence_document(
                compliance_policy,
                catalog_revision=document["revision"],
                reason=reason,
                generated_at=now,
                target_python_version=compliance_target_python_version,
                host_git_verified=compliance_host_git_verified,
            )
            if evidence_out is not None:
                evidence_out.clear()
                evidence_out.update(evidence)
            report["compliance"] = {
                "status": "not_run",
                "reason": reason,
                **evidence["summary"],
                "mode": compliance_policy.mode,
                "enforcement": compliance_policy.enforcement,
                "host_commit": compliance_policy.host_commit,
            }
            report["compliance_rejected"] = []
        else:
            compliance_results = [
                result.compliance for result in results if result.compliance is not None
            ]
            evidence = build_evidence_document(
                compliance_policy,
                compliance_results,
                catalog_revision=document["revision"],
                generated_at=now,
                target_python_version=compliance_target_python_version,
                host_git_verified=compliance_host_git_verified,
            )
            if evidence_out is not None:
                evidence_out.clear()
                evidence_out.update(evidence)
            report["compliance"] = {
                "status": evidence["status"],
                **evidence["summary"],
                "mode": compliance_policy.mode,
                "enforcement": compliance_policy.enforcement,
                "host_commit": compliance_policy.host_commit,
            }
            report["compliance_rejected"] = sorted(compliance_rejected)
            if compliance_policy.mode == "enforce":
                report["compliance_preview_only"] = True
    return document, report


def main() -> int:
    """读取实时公开目录并生成本轮临时文件及报告；仓库内不维护目录快照或采集状态。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-url", default=os.environ.get("AUTOMAS_PUBLIC_URL", ""))
    parser.add_argument("--packages", type=Path, default=Path("config/packages.json"))
    parser.add_argument("--blacklist", type=Path, default=Path("config/blacklist.json"))
    parser.add_argument("--output", type=Path, default=Path("api/v1/plugins.json"))
    parser.add_argument("--report", type=Path, default=Path("collect-report.json"))
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--preview", action="store_true", help="仅生成预览产物，不可发布到线上")
    parser.add_argument("--publish-icons", action="store_true", help="将头像发布到数据站")
    parser.add_argument("--rebuild", action="store_true", help="重新采集线上已知包和发现的包")
    parser.add_argument(
        "--compliance-config",
        type=Path,
        default=Path("config/compliance.json"),
        help="市场合规复跑配置文件（固定宿主提交、官方来源清单与显式摘要白名单）",
    )
    parser.add_argument(
        "--compliance-mode",
        choices=("off", "report", "enforce"),
        default=None,
        help="覆盖配置中的市场合规执行模式（off / report / enforce）",
    )
    parser.add_argument(
        "--host-repo",
        type=Path,
        default=None,
        help="已检出到固定 host_commit 的 AUTO-MAS 主仓路径",
    )
    parser.add_argument(
        "--host-python",
        type=Path,
        default=None,
        help="用于执行主仓 plugin_compliance_check.py 的 Python 解释器路径",
    )
    parser.add_argument(
        "--compliance-output",
        type=Path,
        default=Path("compliance-evidence.json"),
        help="市场合规复跑证据输出路径",
    )
    parser.add_argument(
        "--compliance-prepare-error",
        default="",
        help="记录上游宿主检出或环境准备失败原因（report 模式降级为未运行，enforce 模式阻断发布）",
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    try:
        _validate_distinct_output_paths(args.output, args.report, args.compliance_output)
    except ValueError as error:
        log.error("Collection failed: %s", error)
        return 1
    try:
        if args.preview and args.publish_icons:
            raise ValueError("--preview cannot be combined with --publish-icons")
        if args.publish_icons:
            validate_icon_target(
                os.environ.get("AUTOMAS_BASE_URL") or DEFAULT_BASE_URL, args.public_url
            )
        blacklist = Blacklist.from_config(json.loads(args.blacklist.read_text(encoding="utf-8")))
        compliance_policy: CompliancePolicy | None = None
        compliance_evaluator = None
        compliance_not_run_reason: str | None = None
        target_python_version = TARGET_PYTHON_VERSION
        host_git_verified = False
        if args.compliance_config.is_file():
            compliance_policy = CompliancePolicy.from_config(
                load_json_strict(args.compliance_config.read_text(encoding="utf-8"))
            )
            if args.compliance_mode is not None:
                compliance_policy = compliance_policy.with_mode(args.compliance_mode)
        elif args.compliance_mode and args.compliance_mode != "off":
            raise ValueError(f"compliance config not found: {args.compliance_config}")
        if compliance_policy is not None and compliance_policy.mode != "off":
            if compliance_policy.mode == "enforce" and args.publish_icons:
                raise ValueError(
                    "compliance mode 'enforce' is currently preview-only and cannot be "
                    "combined with --publish-icons"
                )
            prepare_error = args.compliance_prepare_error.strip() or None
            if prepare_error is None and args.host_repo is None:
                prepare_error = "--host-repo is required when compliance mode is active"
            elif prepare_error is None and args.host_repo is not None:
                host_repo_abs = Path(os.path.abspath(args.host_repo))
                try:
                    host_git_verified = verify_host_repo(
                        host_repo_abs, compliance_policy.host_commit
                    )
                    target_python_version = resolve_target_python_version(host_repo_abs)
                except (ValueError, OSError, subprocess.SubprocessError, UnicodeError) as exc:
                    prepare_error = str(exc)
                else:
                    if args.host_python is not None:
                        raw_py = str(args.host_python)
                        if args.host_python.is_absolute() or "/" in raw_py or "\\" in raw_py:
                            host_py_abs = Path(abspath_no_symlink(args.host_python))
                            if not host_py_abs.is_file():
                                prepare_error = f"host python not found: {host_py_abs}"
            if prepare_error is not None:
                if compliance_policy.mode == "enforce":
                    raise ValueError(f"compliance host preparation failed: {prepare_error}")
                log.warning(
                    "Compliance host preparation failed in report mode; continuing catalog "
                    "refresh with compliance marked not_run: %s",
                    prepare_error,
                )
                compliance_not_run_reason = prepare_error
            elif args.host_repo is not None:
                deadline = (
                    time.monotonic() + _REPORT_COMPLIANCE_BUDGET_SECONDS
                    if compliance_policy.mode == "report"
                    else None
                )
                compliance_evaluator = partial(
                    evaluate_package,
                    policy=compliance_policy,
                    host_repo=Path(os.path.abspath(args.host_repo)),
                    host_python=(
                        Path(abspath_no_symlink(args.host_python)) if args.host_python else None
                    ),
                    deadline=deadline,
                )
        previous = read_public_catalog(args.public_url)
        packages = json.loads(args.packages.read_text(encoding="utf-8"))
        inline_revision = None
        if previous is not None:
            previous, inline_revision = _collection_source(previous)
        source_revision = inline_revision
        known_packages = ()
        if args.rebuild and previous is not None and source_revision is None:
            source_revision, old_names = rebuild_inputs(previous)
            try:
                previous = validate_catalog(previous)
            except ValueError:
                known_packages = tuple(old_names)
                previous = None
        requires_rebuild = inline_revision is not None and not args.rebuild
        icon_publisher = None
        if args.publish_icons and not requires_rebuild:
            token = os.environ.get("AUTOMAS_ICON_TOKEN") or os.environ.get("AUTOMAS_TOKEN", "")
            if not token.strip() or "\r" in token or "\n" in token:
                raise PublishError("set AUTOMAS_ICON_TOKEN to a data-center Access Key")
            icon_publisher = partial(publish_icon, token=token)
        evidence_doc: dict = {}
        document, report = collect(
            previous=previous,
            packages=packages,
            known_packages=known_packages,
            blacklist=blacklist,
            discover=args.rebuild or args.discover or previous is None,
            preview=args.preview,
            icon_publisher=icon_publisher,
            compliance_policy=compliance_policy,
            compliance_evaluator=compliance_evaluator,
            compliance_not_run_reason=compliance_not_run_reason,
            compliance_target_python_version=target_python_version,
            compliance_host_git_verified=host_git_verified,
            evidence_out=evidence_doc,
        )
        if source_revision is not None:
            report["source_revision"] = source_revision
            report["changed"] = document["revision"] != source_revision
        if requires_rebuild:
            report["requires_rebuild"] = True
            report["publishable"] = False
        write_document(args.output, document)
        write_document(args.report, report)
        if evidence_doc:
            write_document(args.compliance_output, evidence_doc)
        else:
            _cleanup_stale_evidence(args.compliance_output)
    except (OSError, ValueError, TypeError, PublishError, subprocess.SubprocessError) as error:
        write_document(args.report, {"error": str(error), "changed": False, "publishable": False})
        log.error("Collection failed: %s", error)
        return 1
    log.info(
        "Catalog %s: %s plugins", "changed" if report["changed"] else "unchanged", report["plugins"]
    )
    return 0
