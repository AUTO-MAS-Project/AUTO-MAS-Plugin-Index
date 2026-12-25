"""插件目录 v2 线协议；宿主与生成器通过相同样例校验契约。"""

import hashlib
import json
import re
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path

from packaging.licenses import InvalidLicenseExpression, canonicalize_license_expression
from packaging.version import Version

PLUGIN_ID_PATTERN = re.compile(r'(?!\.{1,2}$)[^/\\:*?"<>|\s\x00-\x1f]+')
MAX_BYTES = 8 * 1024 * 1024
MAX_ICON_BYTES = 32 * 1024
ICON_PROJECT = "auto-mas"
ICON_CATEGORY = "plugin-icons"
_ICON_PATH = re.compile(
    rf"/api/v1/files/{ICON_PROJECT}/{ICON_CATEGORY}/[a-z0-9][a-z0-9-]{{0,127}}"
    r"/cover\?version_no=[1-9][0-9]{0,18}"
)
PACKAGE_NAME_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
TEXT_FIELDS = (
    "package_name",
    "plugin_name",
    "version",
    "docs_url",
    "homepage",
    "repository",
    "author",
    "license",
)
ENTRY_FIELDS = {
    *TEXT_FIELDS,
    "changelog",
    "requires_dist",
    "display_name_i18n",
    "description_i18n",
    "tags_i18n",
}


def package_key(name: str) -> str:
    """按 Python 发行包名称规则统一大小写和连续分隔符。"""
    return re.sub(r"[-_.]+", "-", name).lower()


def canonical_bytes(value: object) -> bytes:
    """以稳定键序和 UTF-8 编码输出 JSON，避免格式变化产生新的目录版本。"""
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def validate_entries(raw: object) -> list[dict]:
    """校验完整展示元信息及身份唯一性，保留扩展字段供摘要校验。"""
    if not isinstance(raw, list):
        raise ValueError("plugins must be a list")
    packages, identities = set(), set()
    entries = []
    for item in raw:
        if not isinstance(item, dict) or not ENTRY_FIELDS.issubset(item):
            raise ValueError("missing plugin fields for catalog v2")
        _validate_presentation(item)
        if any(not isinstance(item[field], str) for field in TEXT_FIELDS):
            raise ValueError("plugin text fields must be strings")
        package, identity = item["package_name"], item["plugin_name"]
        if not PACKAGE_NAME_PATTERN.fullmatch(package):
            raise ValueError("invalid package name")
        if not PLUGIN_ID_PATTERN.fullmatch(identity):
            raise ValueError("invalid plugin identity")
        if identity == "auto_mas_core" or not item["version"].strip():
            raise ValueError("core is not a market plugin; version must be nonempty")
        if package_key(package) in packages or identity in identities:
            raise ValueError("duplicate package or plugin identity")
        packages.add(package_key(package))
        identities.add(identity)
        notes = item["changelog"]
        if not isinstance(notes, list) or len(notes) > 5:
            raise ValueError("changelog must contain at most five releases")
        previous_version = None
        for note in notes:
            if not isinstance(note, dict) or not {"version", "body"}.issubset(note):
                raise ValueError("invalid changelog entry")
            if not all(
                isinstance(note[key], str) and note[key].strip() for key in ("version", "body")
            ):
                raise ValueError("empty changelog version or body")
            version = Version(note["version"])
            if version > Version(item["version"]) or (
                previous_version is not None and version >= previous_version
            ):
                raise ValueError("changelog must contain published versions in descending order")
            previous_version = version
        requirements = item["requires_dist"]
        if not isinstance(requirements, list) or not all(isinstance(v, str) for v in requirements):
            raise ValueError("requires_dist must be a list of strings")
        for field in ("display_name_i18n", "description_i18n", "tags_i18n"):
            values = item[field]
            if not isinstance(values, dict) or not values:
                raise ValueError(f"{field} must be a nonempty language map")
            for locale, value in values.items():
                if not isinstance(locale, str) or not locale:
                    raise ValueError("locale must be nonempty")
                if field == "tags_i18n":
                    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                        raise ValueError("tags must be lists of strings")
                elif not isinstance(value, str) or not value:
                    raise ValueError("translated text must be nonempty")
        entries.append(deepcopy(item))
    return sorted(entries, key=lambda item: package_key(item["package_name"]))


def _validate_presentation(item: dict) -> None:
    organization = item.get("publisher_organization")
    if organization is not None and (
        not isinstance(organization, str)
        or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", organization)
    ):
        raise ValueError("invalid PyPI publisher organization")
    icon = item.get("icon_png")
    if icon is not None and (not isinstance(icon, str) or not _ICON_PATH.fullmatch(icon)):
        raise ValueError("invalid catalog icon path")


def content_revision(entries: list[dict], *, schema_version: int = 2) -> str:
    """只计算协议版本和插件业务内容的摘要，不将轮询时间作为变更。"""
    return hashlib.sha256(
        canonical_bytes({"schema_version": schema_version, "plugins": entries})
    ).hexdigest()


def rebuild_inputs(raw: dict) -> tuple[str, list[str]]:
    """全量重建只继承已知包名，验证来源摘要，不解释或沿用旧条目字段。"""
    if (
        not isinstance(raw, dict)
        or not isinstance(raw.get("plugins"), list)
        or type(raw.get("schema_version")) is not int
        or raw["schema_version"] not in (1, 2)
    ):
        raise ValueError("invalid rebuild source")
    entries = raw["plugins"]
    revision = content_revision(entries, schema_version=raw["schema_version"])
    if raw.get("revision") != revision:
        raise ValueError("invalid rebuild source revision")
    names = []
    for entry in entries:
        if (
            not isinstance(entry, dict)
            or not isinstance(name := entry.get("package_name"), str)
            or not name
        ):
            raise ValueError("invalid rebuild source package")
        names.append(name)
    return revision, names


def validate_catalog(raw: object) -> dict:
    """校验目录结构、内容摘要和带时区时间；不以发布时间判定目录过期。"""
    required = {"schema_version", "revision", "updated_at", "plugins"}
    if not isinstance(raw, dict) or not required.issubset(raw):
        raise ValueError("invalid catalog envelope")
    schema_version = raw["schema_version"]
    if type(schema_version) is not int or schema_version != 2:
        raise ValueError("unsupported catalog schema version")
    if not isinstance(raw["updated_at"], str):
        raise ValueError("updated_at must be a timestamp")
    stamp = datetime.fromisoformat(raw["updated_at"])
    if stamp.tzinfo is None or stamp.utcoffset() is None:
        raise ValueError("updated_at must include a timezone")
    entries = validate_entries(raw["plugins"])
    if raw["revision"] != content_revision(entries):
        raise ValueError("catalog revision does not match content")
    return {**raw, "plugins": entries}


def license_expression(*candidates: object) -> str:
    """按优先级读取完整的 SPDX 表达式，旧 License 字段可能包含整份协议。"""
    for value in candidates:
        if not isinstance(value, str):
            continue
        text = value.strip()
        if not text or len(text.splitlines()) != 1:
            continue
        try:
            return canonicalize_license_expression(text)
        except InvalidLicenseExpression:
            continue
    return ""


def build_catalog(
    entries: list[dict],
    *,
    previous: dict | None = None,
    now: datetime | None = None,
) -> dict:
    """生成完整目录；内容不变时复用整个旧文档，避免刷新时间制造提交与上传。"""
    entries = validate_entries(entries)
    # 仅清理新目录的副本。旧目录必须先按原值校验 revision。
    for entry in entries:
        entry["license"] = license_expression(entry["license"])
    revision = content_revision(entries)
    if previous is not None:
        previous = validate_catalog(previous)
        if previous["revision"] == revision:
            return previous
    stamp = now or datetime.now(UTC)
    return validate_catalog(
        {
            "schema_version": 2,
            "revision": revision,
            "updated_at": stamp.isoformat(),
            "plugins": entries,
        }
    )


def write_document(path: Path, document: dict) -> None:
    """在同目录写入临时文件后原子替换，保留失败前已可用的 JSON 文件。"""
    import os
    import tempfile

    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary_path = Path(temporary)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(canonical_bytes(document) + b"\n")
        temporary_path.replace(path)
    finally:
        temporary_path.unlink(missing_ok=True)
