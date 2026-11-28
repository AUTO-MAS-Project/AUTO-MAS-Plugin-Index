"""直接读取数据站现有目录，采集 PyPI 元信息并生成需要发布的完整结果。"""

import argparse
import json
import logging
import os
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit

from .blacklist import Blacklist, pypi_organization
from .changelog import fetch_markdown, release_notes
from .http import get_json
from .icon import fetch_icon
from .metadata import parse_project
from .protocol import (
    ENTRY_FIELDS,
    build_catalog,
    package_key,
    rebuild_inputs,
    validate_catalog,
    validate_entries,
    write_document,
)

PYPI = "https://pypi.org"
_SIMPLE_JSON = "application/vnd.pypi.simple.v1+json"
log = logging.getLogger(__name__)


@dataclass
class _PackageResult:
    name: str
    draft: dict | None = None
    error: str | None = None
    blocked: bool = False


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
    get=get_json,
    discovery=discover_packages,
    fetch_notes=fetch_markdown,
    icon_loader=fetch_icon,
    schema_version: int = 2,
    previous_v3: dict | None = None,
    now: datetime | None = None,
) -> tuple[dict, dict]:
    """联合数据站已知包与补录包采集；已知读取失败不发布残缺目录，无变化保留原文档时间。"""
    if previous is not None:
        previous = validate_catalog(previous, expected_version=2)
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
            if schema_version == 3:
                draft.update(icon_png=None, publisher_organization=None)
                try:
                    organization = pypi_organization(payload)
                    if organization is not None and not re.fullmatch(
                        r"[a-z0-9][a-z0-9-]{0,99}", organization
                    ):
                        raise ValueError("unsupported PyPI organization slug")
                    draft["publisher_organization"] = organization
                except ValueError as error:
                    log.warning("Ignoring organization of %s: %s", name, error)
                try:
                    draft["icon_png"] = icon_loader(payload, draft)
                except (OSError, ValueError, RuntimeError, TypeError, NotImplementedError) as error:
                    log.warning("Ignoring icon of %s: %s", name, type(error).__name__)
            validate_entries([draft], schema_version=schema_version)
            return _PackageResult(name, draft=draft)
        except HTTPError as error:
            if error.code == 404 and name not in configured:
                return _PackageResult(name)
            return _PackageResult(name, error=f"HTTP {error.code}")
        except (OSError, ValueError, TypeError) as error:
            return _PackageResult(name, error=type(error).__name__)

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(read, sorted(names)))
    blocked.update(result.name for result in results if result.blocked)
    failures = [(result.name, result.error) for result in results if result.error]
    drafts = [result.draft for result in results if result.draft is not None]
    # 已知插件被封禁时，允许目录合法变空，未知候选失败不妨碍下架。
    if failures and (
        any(name in required for name, _ in failures) or (not drafts and not (known & blocked))
    ):
        raise ValueError(f"catalog incomplete; keep published catalog: {failures}")
    for name, error in failures:
        log.warning("Skipping unknown candidate %s: %s", name, error)
    if schema_version == 3:
        icon_budget = 1024 * 1024
        for draft in sorted(drafts, key=lambda entry: package_key(entry["package_name"])):
            if (icon := draft["icon_png"]) is not None:
                if len(icon) <= icon_budget:
                    icon_budget -= len(icon)
                else:
                    log.warning("Catalog icon budget reached: %s", draft["package_name"])
                    draft["icon_png"] = None
    baseline = previous_v3 if schema_version == 3 else previous
    document = build_catalog(drafts, previous=baseline, now=now, schema_version=schema_version)
    return document, {
        "changed": baseline is None or document["revision"] != baseline["revision"],
        "checked_packages": len(names),
        "plugins": len(drafts),
        "blocked": sorted(blocked),
        "skipped": failures,
    }


def main() -> int:
    """读取实时公开目录并生成本轮临时文件及报告；仓库内不维护目录快照或采集状态。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-url", default=os.environ.get("AUTOMAS_PUBLIC_URL", ""))
    parser.add_argument("--packages", type=Path, default=Path("config/packages.json"))
    parser.add_argument("--blacklist", type=Path, default=Path("config/blacklist.json"))
    parser.add_argument("--output", type=Path, default=Path("api/v1/plugins.json"))
    parser.add_argument("--v3-output", type=Path)
    parser.add_argument("--v3-public-url", default=os.environ.get("AUTOMAS_V3_PUBLIC_URL", ""))
    parser.add_argument("--report", type=Path, default=Path("collect-report.json"))
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--rebuild", action="store_true", help="重新采集线上已知包和发现的包")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    try:
        blacklist = Blacklist.from_config(json.loads(args.blacklist.read_text(encoding="utf-8")))
        previous = read_public_catalog(args.public_url)
        previous_v3 = None
        if args.v3_output:
            try:
                raw_v3 = read_public_catalog(args.v3_public_url)
                if raw_v3 is not None:
                    previous_v3 = validate_catalog(raw_v3, expected_version=3)
            except (HTTPException, OSError, ValueError) as error:
                log.warning("Could not read previous v3 catalog: %s", type(error).__name__)
        packages = json.loads(args.packages.read_text(encoding="utf-8"))
        source_revision = None
        known_packages = ()
        if args.rebuild and previous is not None:
            source_revision, old_names = rebuild_inputs(previous)
            if previous["schema_version"] != 2:
                known_packages = tuple(old_names)
                previous = None
        document, report = collect(
            previous=previous,
            packages=packages,
            known_packages=known_packages,
            blacklist=blacklist,
            discover=args.rebuild or args.discover or previous is None,
            schema_version=3 if args.v3_output else 2,
            previous_v3=previous_v3,
        )
        if source_revision is not None:
            report["source_revision"] = source_revision
        if args.v3_output:
            write_document(args.v3_output, document)
            document = build_catalog(
                [
                    {key: value for key, value in entry.items() if key in ENTRY_FIELDS}
                    for entry in document["plugins"]
                ],
                previous=previous,
            )
        write_document(args.output, document)
        write_document(args.report, report)
    except (OSError, ValueError, TypeError) as error:
        write_document(args.report, {"error": str(error), "changed": False})
        log.error("Collection failed: %s", error)
        return 1
    log.info(
        "Catalog %s: %s plugins", "changed" if report["changed"] else "unchanged", report["plugins"]
    )
    return 0
