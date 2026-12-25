"""现场读取已发布目录，守护完整采集、无变化和元信息修正的可见契约。"""

import json
from copy import deepcopy
from email.message import Message
from io import BytesIO
from pathlib import Path
from urllib.error import HTTPError
from urllib.response import addinfourl

import jsonschema
import pytest

from plugin_index import http
from plugin_index.blacklist import Blacklist
from plugin_index.collect import collect, main, read_public_catalog
from plugin_index.protocol import build_catalog, content_revision, validate_catalog


def _index_response(url, content_type, body):
    headers = Message()
    headers["Content-Type"] = content_type
    return addinfourl(BytesIO(body), headers, url, 200)


def test_discovery_requests_json_and_keeps_known_packages(catalog, project, monkeypatch):
    """从 JSON 发现新包；总索引暂时缺少已收录包时，仍从单包接口刷新其版本。"""
    media_type = "application/vnd.pypi.simple.v1+json"

    def read_index(request, *, timeout):
        assert request.full_url == "https://pypi.org/simple/"
        assert request.get_header("Accept") == media_type
        body = json.dumps(
            {
                "meta": {"api-version": "1.4"},
                "projects": [{"name": "Auto_MAS_Fresh"}, {"name": "unrelated-package"}],
            }
        ).encode()
        return _index_response(request.full_url, media_type, body)

    new_project = deepcopy(project)
    new_project["info"]["name"] = "auto-mas-fresh"
    new_project["info"]["keywords"] = "auto-mas-plugin,auto-mas-id:fresh"
    project["info"]["version"] = "9.1.0"
    responses = {
        "https://pypi.org/pypi/auto-mas-demo/json": project,
        "https://pypi.org/pypi/auto-mas-fresh/json": new_project,
    }
    monkeypatch.setattr(http, "urlopen", read_index)

    document, _ = collect(previous=catalog, packages=[], discover=True, get=responses.__getitem__)

    assert {item["package_name"]: item["version"] for item in document["plugins"]} == {
        "auto-mas-demo": "9.1.0",
        "auto-mas-fresh": catalog["plugins"][0]["version"],
    }


@pytest.mark.parametrize(
    ("content_type", "body", "error"),
    [
        ("text/html", b"<a href='/simple/auto-mas-demo/'>auto-mas-demo</a>", "content type"),
        ("application/vnd.pypi.simple.v1+json", b'{"projects":{}}', "projects list"),
    ],
)
def test_invalid_index_aborts_discovery(catalog, project, monkeypatch, content_type, body, error):
    """响应格式错误时终止采集，避免把错误当成没有新包。"""
    monkeypatch.setattr(
        http,
        "urlopen",
        lambda request, **_: _index_response(request.full_url, content_type, body),
    )
    with pytest.raises(ValueError, match=error):
        collect(previous=catalog, packages=[], discover=True, get=lambda _: project)


def test_wire_contract_and_metadata_only_change(catalog, project):
    """无变化复用原时间；版本不变但文档地址变化时也生成新目录摘要。"""
    schema = json.loads((Path(__file__).parents[1] / "schema/plugin-index.schema.json").read_text())
    jsonschema.validate(catalog, schema, format_checker=jsonschema.FormatChecker())
    document, report = collect(previous=catalog, packages=[], get=lambda _: project)
    assert document == catalog
    assert not report["changed"]
    project["info"]["project_urls"]["Documentation"] = "https://example.org/new-docs"
    document, report = collect(previous=catalog, packages=[], get=lambda _: project)
    assert report["changed"]
    assert document["revision"] != catalog["revision"]
    assert document["plugins"][0]["docs_url"] == "https://example.org/new-docs"
    assert document["plugins"][0]["version"] == catalog["plugins"][0]["version"]


@pytest.mark.parametrize(
    ("expression", "legacy", "expected"),
    [
        ("MIT", "Apache-2.0", "MIT"),
        ("invalid", " BSD-3-Clause ", "BSD-3-Clause"),
        (None, "AGPL-3.0-or-later AND GPL-3.0", "AGPL-3.0-or-later AND GPL-3.0"),
        ("LicenseRef-MITNC-1.0", "", "LicenseRef-MITNC-1.0"),
        (None, "MIT\nCopyright (c) Example", ""),
        ([], "https://example.org/LICENSE", ""),
    ],
)
def test_license_refresh_replaces_legacy_text(catalog, project, expression, legacy, expected):
    """同版本更新时清除旧目录里的协议全文，不丢弃插件或有效的复合许可。"""
    catalog["plugins"][0]["license"] = "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3"
    catalog["revision"] = content_revision(catalog["plugins"])
    project["info"].update(license_expression=expression, license=legacy)
    document, report = collect(previous=catalog, packages=[], get=lambda _: project)
    assert report["changed"]
    (entry,) = validate_catalog(document)["plugins"]
    assert entry["license"] == expected
    assert entry["version"] == catalog["plugins"][0]["version"]


def test_optional_plugin_field_keeps_the_published_catalog_version(catalog):
    """未知可选字段沿用已发布的 v2，字段新增后条目摘要随之更新。"""
    (original,) = catalog["plugins"]
    entry = {
        **original,
        "homepage_i18n": {"en": original["homepage"]},
        "icon_png": "/api/v1/files/auto-mas/plugin-icons/demo/cover?version_no=1",
    }
    document = build_catalog([entry], previous=catalog)

    assert document["schema_version"] == catalog["schema_version"] == 2
    assert document["revision"] != catalog["revision"]
    assert validate_catalog(document)["plugins"] == [entry]
    schema = json.loads((Path(__file__).parents[1] / "schema/plugin-index.schema.json").read_text())
    jsonschema.validate(document, schema, format_checker=jsonschema.FormatChecker())


def test_data_station_is_the_comparison_source(catalog):
    """每轮从公开地址读取上一版，真实读取失败时不退化为空目录再覆盖数据站。"""
    calls = []

    def get(url, **kwargs):
        """记录实际公开读取地址并提供完整已发布目录。"""
        calls.append(url)
        return catalog

    assert (
        read_public_catalog("https://data.auto-mas.top/api/v1/files/a/b/c/download", get=get)
        == catalog
    )
    assert len(calls) == 1

    def failed(*args, **kwargs):
        """模拟数据站不可读，禁止将它当作首次初始化。"""
        raise OSError("offline")

    with pytest.raises(OSError):
        read_public_catalog("https://data.auto-mas.top/api/v1/files/a/b/c/download", get=failed)


def test_known_failure_does_not_publish_partial_catalog(catalog, project):
    """已收录插件网络失败时明确中止，即使新发现候选可读也不能发布残缺目录。"""
    original = deepcopy(catalog)

    def get(url):
        """让旧插件读取失败，另一个候选合法但不能掩盖旧插件丢失。"""
        if "/auto-mas-demo/" in url:
            raise OSError("offline")
        result = deepcopy(project)
        result["info"]["name"] = "unprefixed-adapter"
        result["info"]["keywords"] = "auto-mas-plugin,auto-mas-id:other_adapter"
        return result

    with pytest.raises(ValueError, match="incomplete"):
        collect(previous=catalog, packages=["unprefixed-adapter"], get=get)
    assert catalog == original


def test_report_lists_removed_icons_and_remaining_references(catalog, project):
    shared = "/api/v1/files/auto-mas/plugin-icons/shared"
    orphan = "/api/v1/files/auto-mas/plugin-icons/orphan"
    current_icon = f"{shared}/cover?version_no=2"
    (demo,) = catalog["plugins"]
    previous = build_catalog(
        [
            {**demo, "icon_png": current_icon},
            {
                **demo,
                "package_name": "auto-mas-blocked",
                "plugin_name": "blocked_adapter",
                "icon_png": f"{shared}/cover?version_no=1",
            },
            {
                **demo,
                "package_name": "auto-mas-gone",
                "plugin_name": "gone_adapter",
                "icon_png": f"{orphan}/cover?version_no=1",
            },
            {
                **demo,
                "package_name": "auto-mas-gone-too",
                "plugin_name": "gone_too_adapter",
                "icon_png": f"{orphan}/cover?version_no=1",
            },
        ]
    )

    def get(url):
        if "/auto-mas-demo/" in url:
            return project
        assert "/auto-mas-gone/" in url or "/auto-mas-gone-too/" in url
        raise HTTPError(url, 404, "removed", {}, None)

    document, report = collect(
        previous=previous,
        packages=[],
        blacklist=Blacklist.from_config({"packages": ["auto-mas-blocked"]}),
        get=get,
    )

    assert len(document["plugins"]) == 1
    assert document["plugins"][0]["icon_png"] == current_icon
    assert report["catalog_revision"] == document["revision"]
    assert report["removed_plugin_icons"] == [
        {
            "file_path": shared,
            "removed_plugins": [{"package_name": "auto-mas-blocked", "reason": "blacklisted"}],
            "referenced_by": ["auto-mas-demo"],
        },
        {
            "file_path": orphan,
            "removed_plugins": [
                {"package_name": "auto-mas-gone", "reason": "removed"},
                {"package_name": "auto-mas-gone-too", "reason": "removed"},
            ],
            "referenced_by": [],
        },
    ]


def test_explicit_removal_and_nonprefix_registration(catalog, project):
    """真实 404 可移除旧包；补录包不必使用命名前缀，仍须通过完整插件声明校验。"""

    def get(url):
        """模拟旧插件已下架、新插件通过补录被发现。"""
        if "/auto-mas-demo/" in url:
            raise HTTPError(url, 404, "removed", {}, None)
        result = deepcopy(project)
        result["info"]["name"] = "unprefixed-adapter"
        return result

    document, _ = collect(previous=catalog, packages=["unprefixed-adapter"], get=get)
    assert [entry["package_name"] for entry in document["plugins"]] == ["unprefixed-adapter"]


@pytest.mark.parametrize("mode", [None, "v1", "inline-rebuild", "inline-refresh", "inline-preview"])
def test_cli_reads_default_package_blacklist(catalog, tmp_path, monkeypatch, mode):
    """刷新和重建都过滤已知的被封禁包，省去逐包请求。"""
    public_url = "https://data.auto-mas.top/api/v1/files/a/b/c/download"
    rebuild = mode in {"v1", "inline-rebuild"}
    inline = mode is not None and mode.startswith("inline-")
    if mode == "v1":
        catalog["schema_version"] = 1
        for entry in catalog["plugins"]:
            del entry["changelog"]
    elif inline:
        catalog["plugins"][0]["icon_png"] = (
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8"
            "AAwMCAO+aXKcAAAAASUVORK5CYII="
        )
    catalog["revision"] = content_revision(
        catalog["plugins"], schema_version=catalog["schema_version"]
    )

    def open_catalog(request, *, timeout):
        if request.full_url == public_url:
            return BytesIO(json.dumps(catalog).encode("utf-8"))
        assert rebuild and request.full_url == "https://pypi.org/simple/"
        return _index_response(request.full_url, request.headers["Accept"], b'{"projects": []}')

    config = tmp_path / "config"
    config.mkdir()
    packages = [] if mode else ["auto-mas-demo"]
    (config / "packages.json").write_text(json.dumps(packages), encoding="utf-8")
    (config / "blacklist.json").write_text('{"packages": ["Auto_Mas.Demo"]}', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("plugin_index.http.urlopen", open_catalog)
    args = ["plugin-index", "--public-url", public_url]
    if rebuild:
        args.append("--rebuild")
    if mode == "inline-refresh":
        args.append("--publish-icons")
        monkeypatch.delenv("AUTOMAS_ICON_TOKEN", raising=False)
        monkeypatch.delenv("AUTOMAS_TOKEN", raising=False)
    monkeypatch.setattr("sys.argv", args)

    assert main() == 0
    document = json.loads((tmp_path / "api/v1/plugins.json").read_text(encoding="utf-8"))
    report = json.loads((tmp_path / "collect-report.json").read_text(encoding="utf-8"))
    assert document["plugins"] == []
    assert document["revision"] != catalog["revision"]
    assert report["blocked"] == ["auto-mas-demo"]
    assert report["checked_packages"] == 0
    assert report.get("requires_rebuild", False) is (inline and not rebuild)
    if rebuild or inline:
        assert document["schema_version"] == 2
        assert report["source_revision"] == catalog["revision"]


def test_collect_refuses_cross_site_icon_writes(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AUTOMAS_BASE_URL", "https://data.auto-mas.top")
    monkeypatch.setattr(
        "sys.argv",
        [
            "plugin-index",
            "--public-url",
            "https://staging.example/api/v1/files/auto-mas/Client/plugins/download",
            "--publish-icons",
        ],
    )
    assert main() == 1
    report = json.loads((tmp_path / "collect-report.json").read_text(encoding="utf-8"))
    assert "official data-center origin" in report["error"]
    assert not (tmp_path / "api/v1/plugins.json").exists()


@pytest.mark.parametrize(
    ("field", "ownership"),
    [
        ("pypi_users", {"roles": [{"role": "Owner", "user": "Blocked-Account"}]}),
        (
            "pypi_users",
            {
                "roles": [
                    {"role": "Owner", "user": "another-user"},
                    {"role": "Maintainer", "user": "Blocked-Account"},
                ]
            },
        ),
        ("pypi_organizations", {"organization": "Blocked-Account", "roles": []}),
    ],
)
def test_publisher_blacklist_applies_to_all_candidates(catalog, project, field, ownership):
    def get(url):
        name = url.split("/")[-2]
        result = deepcopy(project)
        result["info"]["name"] = name
        if name == "auto-mas-allowed":
            result["info"]["author"] = "Blocked-Account"
            result["ownership"] = {"organization": None, "roles": []}
        else:
            result["ownership"] = ownership
            if name == "auto-mas-demo":
                result["info"]["keywords"] = ""
        return result

    document, report = collect(
        previous=catalog,
        packages=["manual-adapter"],
        blacklist=Blacklist.from_config({field: ["blocked-account"]}),
        discover=True,
        discovery=lambda: ["auto-mas-new", "auto-mas-allowed"],
        get=get,
    )
    assert [entry["package_name"] for entry in document["plugins"]] == ["auto-mas-allowed"]
    assert report["blocked"] == ["auto-mas-demo", "auto-mas-new", "manual-adapter"]
    assert report["skipped"] == []


def test_failed_unknown_candidate_does_not_prevent_removing_last_blocked_plugin(catalog, project):
    document, report = collect(
        previous=catalog,
        packages=[],
        blacklist=Blacklist.from_config({"packages": ["auto-mas-demo"], "pypi_users": ["blocked"]}),
        discover=True,
        discovery=lambda: ["auto-mas-new"],
        get=lambda _: project,
    )
    assert document["plugins"] == []
    assert report["blocked"] == ["auto-mas-demo"]
    assert report["skipped"] == [("auto-mas-new", "ValueError")]


def test_missing_ownership_for_known_package_aborts_collection(catalog, project):
    with pytest.raises(ValueError, match="catalog incomplete"):
        collect(
            previous=catalog,
            packages=[],
            blacklist=Blacklist.from_config({"pypi_users": ["blocked"]}),
            get=lambda _: project,
        )


@pytest.mark.parametrize(
    "config", [None, [], {"users": []}, {"packages": ["a/b"]}, {"pypi_users": "blocked"}]
)
def test_invalid_blacklist_config_is_rejected(config):
    with pytest.raises(ValueError, match="blacklist"):
        Blacklist.from_config(config)


@pytest.mark.parametrize("failure", ["identity", "revision", "schema", "trigger"])
def test_invalid_document_is_rejected(catalog, failure):
    """拒绝身份冲突、摘要篡改、未知协议或带可执行配置字段的目录。"""
    document = deepcopy(catalog)
    if failure == "identity":
        document["plugins"].append(deepcopy(document["plugins"][0]))
    elif failure == "revision":
        document["plugins"][0]["version"] = "99.0"
    elif failure == "schema":
        document["schema_version"] = 1
    else:
        document["plugins"][0]["install"] = True
    with pytest.raises(ValueError):
        validate_catalog(document)


def test_rebuild_drops_removed_discovered_package(project):
    """明确下架的旧候选可从重建结果移除，新包仍按正常发布记录收录。"""

    def get(url):
        if "/removed/" in url:
            raise HTTPError(url, 404, "removed", {}, None)
        return project

    document, _ = collect(
        previous=None, known_packages=("removed",), packages=[project["info"]["name"]], get=get
    )
    assert [item["package_name"] for item in document["plugins"]] == [project["info"]["name"]]


def test_empty_unchanged_catalog_remains_valid():
    """明确空目录可以发布，后续无变化时保留同一目录，不根据年龄强制刷新。"""
    document = build_catalog([])
    assert build_catalog([], previous=document) == document


def test_collects_only_recent_published_notes_and_retains_them_on_failure(project):
    """以 PyPI 版本而非章节数量截取五版，保持身份、正文修正和网络失败时的日志一致。"""
    project["info"].update(version="1.10")
    project["info"]["project_urls"]["Changelog"] = "https://example.org/CHANGELOG.md"
    versions = ["1.1", "1.2", "1.3", "1.4", "1.5", "1.10", "2.0"]
    project["releases"] = {version: [{"filename": "dist.whl"}] for version in versions}
    source = """## [Unreleased]
pending
## [2.0]
future
## [1.10] - 2026-11-19
### Changed
- first
## [1.5]
- second
## [1.1]
too old
"""

    def refresh(previous, fetch):
        return collect(
            previous=previous,
            packages=[project["info"]["name"]],
            get=lambda _: project,
            fetch_notes=fetch,
        )[0]

    first = refresh(None, lambda _: source)
    expected = [
        {"version": "1.10", "body": "### Changed\n- first"},
        {"version": "1.5", "body": "- second"},
    ]
    assert first["plugins"][0]["changelog"] == expected
    edited = refresh(first, lambda _: source.replace("- second", "- corrected"))
    assert edited["revision"] != first["revision"]
    project["info"]["version"] = "2.0"

    def unavailable(_):
        raise OSError("offline")

    fallback = refresh(edited, unavailable)["plugins"][0]
    assert fallback["version"] == "2.0"
    assert fallback["changelog"] == [expected[0], {"version": "1.5", "body": "- corrected"}]
    del project["info"]["project_urls"]["Changelog"]
    assert refresh(edited, unavailable)["plugins"][0]["changelog"] == []
