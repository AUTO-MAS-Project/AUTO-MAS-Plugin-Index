"""解析与宿主一致的插件身份、README i18n 和完整发行元信息。"""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import json
import re
import string
from email.message import Message
from typing import Any, TypedDict

from .protocol import TEXT_FIELDS, license_expression

MARKET_GATE_TAG = "auto-mas-plugin"
PLUGIN_ID_TAG_PREFIX = "auto-mas-id:"
_I18N_COMMENT = re.compile(r"^\s*<!--\s*auto-mas:i18n\s+(.*?)\s*-->", re.DOTALL)


class _DisplayMetadata(TypedDict):
    display_name_i18n: dict[str, str]
    description_i18n: dict[str, str]
    tags_i18n: dict[str, list[str]]


def _read_readme_i18n(readme: str) -> _DisplayMetadata | None:
    """解析 README 专用注释中的三类语言映射，缺失或格式无效时不生成市场声明。"""
    match = _I18N_COMMENT.match(readme)
    if match is None:
        return None
    try:
        declaration = json.loads(match.group(1))
    except json.JSONDecodeError:
        return None
    if not isinstance(declaration, dict):
        return None

    def text_map(field: str) -> dict[str, str]:
        """读取名称或简介的语言映射，过滤空语言键及非文本条目。"""
        values = declaration.get(field)
        if not isinstance(values, dict):
            return {}
        return {
            locale: value
            for locale, value in values.items()
            if isinstance(locale, str) and locale and isinstance(value, str) and value
        }

    display_name = text_map("display_name_i18n")
    description = text_map("description_i18n")
    raw_tags = declaration.get("tags_i18n")
    if not display_name or not description or not isinstance(raw_tags, dict):
        return None
    tags = {
        locale: list(values)
        for locale, values in raw_tags.items()
        if isinstance(locale, str)
        and locale
        and isinstance(values, list)
        and all(isinstance(value, str) for value in values)
    }
    if not tags:
        return None
    return {
        "display_name_i18n": display_name,
        "description_i18n": description,
        "tags_i18n": tags,
    }


def _view(
    meta: Message[Any, Any] | importlib_metadata.PackageMetadata | dict[str, Any],
) -> dict[str, Any] | None:
    """统一中间视图；门禁失败返回 None。供 meta / record 两路复用。"""
    # ── 展平 Name / Version / Summary / Keywords / URLs / Requires-Dist ──
    if isinstance(meta, dict):
        info = meta.get("info") if isinstance(meta.get("info"), dict) else meta
        assert isinstance(info, dict)
        name = str(info.get("name") or "")
        version = str(info.get("version") or "")
        summary = str(info.get("summary") or "")
        readme = str(info.get("description") or "")
        author = str(info.get("author") or info.get("author_email") or "")
        license_text = license_expression(info.get("license_expression"), info.get("license"))
        raw_kw = info.get("keywords")
        raw_urls: object = info.get("project_urls") or {}
        raw_requires = info.get("requires_dist") or []
        requires = (
            [str(item) for item in raw_requires if item] if isinstance(raw_requires, list) else []
        )
    else:
        name = str(meta.get("Name") or "")
        version = str(meta.get("Version") or "")
        summary = str(meta.get("Summary") or "")
        description = meta.get("Description")
        if not description and isinstance(meta, Message):
            description_body = meta.get_payload(decode=True)
            description = (
                description_body.decode("utf-8") if isinstance(description_body, bytes) else ""
            )
        readme = description if isinstance(description, str) else ""
        author = str(meta.get("Author") or meta.get("Author-email") or "")
        license_text = license_expression(meta.get("License-Expression"), meta.get("License"))
        raw_kw = meta.get("Keywords")
        get_all = getattr(meta, "get_all", None)
        raw_urls = (get_all("Project-URL") if callable(get_all) else None) or []
        raw_requires = get_all("Requires-Dist") if callable(get_all) else None
        requires = (
            [str(item) for item in raw_requires if item] if isinstance(raw_requires, list) else []
        )

    # Keywords 只承载普通关键词与插件身份门禁，不再编码语言映射。
    if isinstance(raw_kw, list):
        kw_text = ", ".join(str(item).strip() for item in raw_kw if str(item).strip())
    else:
        kw_text = str(raw_kw or "").strip()
    if "," in kw_text:
        tokens = [item.strip() for item in kw_text.split(",") if item.strip()]
    else:
        tokens = [item.strip() for item in kw_text.split() if item.strip()]

    # ── 门禁：auto-mas-plugin + 唯一合法 auto-mas-id: ──
    if MARKET_GATE_TAG not in tokens:
        return None
    ids = [
        item[len(PLUGIN_ID_TAG_PREFIX) :]
        for item in tokens
        if item.startswith(PLUGIN_ID_TAG_PREFIX)
    ]
    if len(ids) != 1 or not ids[0] or "/" in ids[0] or " " in ids[0]:
        return None
    plugin_name = ids[0]

    # Project-URL 标签按 PyPA 规范移除 ASCII 标点、空白后转小写，三种来源共用。
    urls: dict[str, str] = {}
    removal = str.maketrans("", "", string.punctuation + string.whitespace)
    if isinstance(raw_urls, dict):
        for label, url in raw_urls.items():
            if label and url:
                urls[str(label).translate(removal).lower()] = str(url).strip()
    else:
        items = (
            [str(item) for item in raw_urls]
            if isinstance(raw_urls, list)
            else ([str(raw_urls)] if raw_urls else [])
        )
        for item in items:
            if "," in item:
                label, url = item.split(",", 1)
                urls[label.translate(removal).lower()] = url.strip()
    docs_url = next(
        (str(urls[key]) for key in ("documentation", "docs") if urls.get(key)),
        "",
    )
    homepage = next(
        (str(urls[key]) for key in ("homepage", "home") if urls.get(key)),
        "",
    )

    return {
        "package_name": name,
        "plugin_name": plugin_name,
        "version": version,
        "summary": summary,
        "docs_url": docs_url,
        "changelog_url": urls.get("changelog", ""),
        "homepage": homepage,
        "repository": next(
            (
                urls[key]
                for key in ("repository", "source", "sourcecode", "github")
                if urls.get(key)
            ),
            "",
        ),
        "requires_dist": requires,
        "display_metadata": _read_readme_i18n(readme),
        "author": author,
        "license": license_text,
    }


def parse_project(payload: Message[Any, Any] | dict[str, Any]) -> tuple[dict, str] | None:
    """将公开发行元数据转换为目录 v2 条目，缺少市场声明时跳过候选。"""
    view = _view(payload)
    if view is None or view["display_metadata"] is None:
        return None
    if view["plugin_name"] == "auto_mas_core":
        return None
    entry = {key: view[key] for key in TEXT_FIELDS}
    entry.update(requires_dist=view["requires_dist"], **view["display_metadata"])
    return entry, view["changelog_url"]
