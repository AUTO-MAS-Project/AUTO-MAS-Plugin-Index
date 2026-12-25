"""通过公开读取及上传边界验证不重复发布和失败恢复，不执行真实上传。"""

from copy import deepcopy
from hashlib import sha256
from urllib.error import HTTPError

import pytest

from plugin_index.protocol import build_catalog, canonical_bytes, content_revision
from plugin_index.publish import PublishError, publish, publish_icon

PUBLIC = "https://data.auto-mas.top/api/v1/files/auto-mas/Client/plugins/download"


def _report_for(document: dict, *, source_revision: str | None = None) -> dict:
    report: dict = {
        "changed": True,
        "publishable": True,
        "compliance_mode": "off",
        "catalog_revision": document["revision"],
    }
    if source_revision is not None:
        report["source_revision"] = source_revision
    return report


@pytest.mark.parametrize("upload_status", [None, 409])
def test_icon_publish_reuses_same_hash_and_keeps_prior_image_on_change(upload_status):
    content = b"exported PNG bytes"
    changed = b"changed PNG bytes"
    prefix = "/api/v1/files/auto-mas/plugin-icons"
    paths = {
        body: f"{prefix}/png-{sha256(body).hexdigest()}/cover?version_no=1"
        for body in (content, changed)
    }
    published = {}
    uploads = []

    def read(url, *, limit, timeout, content_type):
        assert url.removeprefix("https://data.auto-mas.top") in paths.values()
        assert content_type == "image/png"
        if url not in published:
            raise HTTPError(url, 404, "Not Found", None, None)
        return published[url]

    def upload(url, token, body, note, *, icon_key):
        assert url == "https://data.auto-mas.top/api/v1/user/files"
        assert icon_key == f"png-{sha256(body).hexdigest()}"
        uploads.append(body)
        published[f"https://data.auto-mas.top{paths[body]}"] = body
        if upload_status:
            raise HTTPError(url, upload_status, "Already exists", None, None)

    for body in (content, content, changed, changed):
        assert publish_icon(body, token="test-key", get=read, upload=upload) == paths[body]
    assert uploads == [content, changed]
    assert published[f"https://data.auto-mas.top{paths[content]}"] == content


def test_not_public_icon_does_not_return_a_catalog_path():
    def read(url, **kwargs):
        raise HTTPError(url, 404, "Not Found", None, None)

    with pytest.raises(PublishError, match="publicly downloadable"):
        publish_icon(
            b"PNG bytes",
            token="test-key",
            get=read,
            upload=lambda *args, **kwargs: {},
            sleep=lambda _: None,
        )


def response(*, approved=True):
    """按数据站上传接口声明生成文件、公开路由和发布审核结果。"""
    return {
        "code": 0,
        "data": {
            "id": 7,
            "project_key": "auto-mas",
            "category_key": "Client",
            "file_key": "plugins",
            "published_version_no": 2 if approved else 1,
            "version": {"version_no": 2, "review_status": "approved" if approved else "pending"},
        },
    }


def test_legacy_catalog_can_be_rebuilt_but_not_republished_verbatim(catalog):
    """旧目录的原始摘要仍有效，发布前必须重新生成不含正文的目录。"""
    catalog["plugins"][0]["license"] = "MIT\nCopyright (c) Example"
    catalog["revision"] = content_revision(catalog["plugins"])
    clean = build_catalog(catalog["plugins"], previous=catalog)
    assert clean["plugins"][0]["license"] == ""
    assert clean["revision"] != catalog["revision"]
    with pytest.raises(PublishError, match="license"):
        publish(
            canonical_bytes(catalog),
            file_id=7,
            public_url=PUBLIC,
            token="secret",
            report=_report_for(catalog),
            get=lambda *_: pytest.fail("unexpected network access"),
        )


@pytest.mark.parametrize("different_timestamp", [False, True])
def test_unchanged_public_catalog_does_not_upload(catalog, different_timestamp):
    """目录内容一致时不追加版本，判断依据来自公开下载地址而非仓库快照。"""

    def upload(*args, **kwargs):
        """任何上传都表示无变化跳过契约被破坏。"""
        pytest.fail("unchanged catalog must not upload")

    live = deepcopy(catalog)
    if different_timestamp:
        live["updated_at"] = "2021-01-01T00:00:00+00:00"
    result = publish(
        canonical_bytes(catalog),
        file_id=7,
        public_url=PUBLIC,
        token="secret",
        report=_report_for(catalog),
        get=lambda *args, **kwargs: live,
        upload=upload,
    )
    assert result["state"] == "unchanged"


@pytest.mark.parametrize("lost_response", [False, True])
def test_publish_and_retry_read_live_public_content(catalog, lost_response):
    """正常发布需公开回读；上传已生效但响应丢失时，重试通过现场读取跳过重复提交。"""
    entries = deepcopy(catalog["plugins"])
    entries[0]["version"] = "0.1.2"
    desired = build_catalog(entries, previous=catalog)
    live = [catalog]
    uploads = []

    def upload(url, token, content, note):
        """模拟数据站已经发布新版本，按场景丢失上传响应。"""
        uploads.append(url)
        live[0] = desired
        if lost_response:
            raise TimeoutError("response lost")
        return response()

    kwargs = dict(
        file_id=7,
        public_url=PUBLIC,
        token="secret",
        report=_report_for(desired),
        get=lambda *args, **kwargs: live[0],
        upload=upload,
        sleep=lambda _: None,
    )
    if lost_response:
        with pytest.raises(TimeoutError):
            publish(canonical_bytes(desired), **kwargs)
    else:
        assert publish(canonical_bytes(desired), **kwargs)["state"] == "published"
    assert publish(canonical_bytes(desired), **kwargs)["state"] == "unchanged"
    assert len(uploads) == 1


def test_pending_upload_is_not_reported_as_published(catalog):
    """接口受理但仍待审核时必须失败，不能把上传成功当作目录可供客户端读取。"""
    with pytest.raises(PublishError, match="not published"):
        publish(
            canonical_bytes(catalog),
            file_id=7,
            public_url=PUBLIC,
            token="secret",
            report=_report_for(catalog),
            get=lambda *args, **kwargs: build_catalog([]),
            upload=lambda *args: response(approved=False),
        )


def test_unreadable_data_station_does_not_start_upload(catalog):
    """公开目录读取失败时不猜测内容有变化并盲目创建文件版本。"""

    def get(*args, **kwargs):
        """模拟数据站不可读。"""
        raise OSError("offline")

    def upload(*args):
        """预读失败后不得提交上传。"""
        pytest.fail("must not upload after an uncertain public read")

    with pytest.raises(OSError):
        publish(
            canonical_bytes(catalog),
            file_id=7,
            public_url=PUBLIC,
            token="secret",
            report=_report_for(catalog),
            get=get,
            upload=upload,
        )


@pytest.mark.parametrize("source_schema", [1, 2])
def test_publish_rebuilt_catalog_to_same_file(catalog, source_schema):
    """原地址从已校验的旧摘要切换到图标引用，重复执行识别为已发布。"""
    from plugin_index.protocol import content_revision, rebuild_inputs

    old = deepcopy(catalog)
    old["schema_version"] = source_schema
    if source_schema == 1:
        del old["plugins"][0]["changelog"]
    else:
        old["plugins"][0]["icon_png"] = (
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8"
            "AAwMCAO+aXKcAAAAASUVORK5CYII="
        )
    old["revision"] = content_revision(old["plugins"], schema_version=source_schema)
    catalog = build_catalog(
        [
            {
                **catalog["plugins"][0],
                "icon_png": "/api/v1/files/auto-mas/plugin-icons/png-demo/cover?version_no=1",
            }
        ]
    )
    revision, names = rebuild_inputs(old)
    assert names == [catalog["plugins"][0]["package_name"]]
    live = [old]
    uploads = []

    def upload(url, token, content, note):
        live[0] = catalog
        uploads.append(url)
        return response()

    kwargs = dict(
        file_id=7,
        public_url=PUBLIC,
        token="secret",
        report=_report_for(catalog, source_revision=revision),
        get=lambda *args, **kw: live[0],
        upload=upload,
        sleep=lambda _: None,
        replace_revision=revision,
    )
    payload = canonical_bytes(catalog)
    assert publish(payload, **kwargs)["state"] == "published"
    assert publish(payload, **kwargs)["state"] == "unchanged"
    assert len(uploads) == 1


def test_publisher_rejects_other_catalog_versions(catalog):
    """公共下载地址仅接收 v2。"""
    with pytest.raises(ValueError, match="unsupported catalog schema version"):
        publish(
            canonical_bytes({**catalog, "schema_version": 3}),
            file_id=7,
            public_url=PUBLIC,
            token="test-token",
            get=lambda *args, **kwargs: pytest.fail("must validate before publication"),
        )


def test_publish_refuses_icons_on_another_data_center(catalog):
    [entry] = catalog["plugins"]
    document = build_catalog(
        [{**entry, "icon_png": "/api/v1/files/auto-mas/plugin-icons/one/cover?version_no=1"}]
    )
    base_url = "https://staging.example"
    with pytest.raises(PublishError, match="official data-center origin"):
        publish(
            canonical_bytes(document),
            file_id=7,
            public_url=f"{base_url}/api/v1/files/auto-mas/Client/plugins/download",
            base_url=base_url,
            token="test-key",
            report=_report_for(document),
            get=lambda *args, **kwargs: pytest.fail(
                "must reject before contacting the data center"
            ),
        )
