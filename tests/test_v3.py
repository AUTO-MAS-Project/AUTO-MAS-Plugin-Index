"""验证真实 wheel 归档和 PyPI 归属进入 v3，旧版目录仍符合 v2 契约。"""

from base64 import b64decode
from copy import deepcopy
from email.message import EmailMessage
from hashlib import sha256
from http.client import IncompleteRead
from io import BytesIO
from struct import unpack_from
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from PIL import Image

from plugin_index.collect import collect
from plugin_index.icon import fetch_icon
from plugin_index.protocol import ENTRY_FIELDS, build_catalog, validate_catalog


def _wheel(project, *, plugin_id="demo_adapter", png=True, corrupt=False, animated=False):
    image = BytesIO()
    frame = Image.new("RGBA", (256, 256), (10, 20, 30, 255))
    if animated:
        frame.save(
            image,
            "PNG",
            save_all=True,
            append_images=[Image.new("RGBA", frame.size, "red")],
        )
    else:
        frame.save(image, "PNG")
    metadata = EmailMessage()
    metadata["Name"] = "auto-mas-demo"
    metadata["Version"] = "0.1.1"
    metadata["Keywords"] = f"auto-mas-plugin,auto-mas-id:{plugin_id}"
    metadata.set_content(project["info"]["description"], charset="utf-8")
    wheel = BytesIO()
    with ZipFile(wheel, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("auto_mas_demo-0.1.1.dist-info/METADATA", metadata.as_bytes())
        archive.writestr(
            "demo_adapter/auto_mas_icon.png", image.getvalue() if png else b"invalid PNG"
        )
    if not corrupt:
        return wheel.getvalue()
    raw = bytearray(wheel.getvalue())
    with ZipFile(wheel) as archive:
        offset = archive.getinfo("demo_adapter/auto_mas_icon.png").header_offset
    name_size, extra_size = unpack_from("<HH", raw, offset + 26)
    # Use a reserved DEFLATE block type to fail only when decoding the member.
    raw[offset + 30 + name_size + extra_size] = 7
    return bytes(raw)


def _pypi_files(wheel):
    return [
        {
            "packagetype": "bdist_wheel",
            "filename": "auto_mas_demo-0.1.1-py3-none-any.whl",
            "url": "https://files.pythonhosted.org/packages/demo.whl",
            "digests": {"sha256": sha256(wheel).hexdigest()},
            "yanked": False,
        }
    ]


@pytest.mark.parametrize(
    "defect", [None, "bad-image", "bad-identity", "truncated-download", "bad-deflate", "animated"]
)
def test_collect_v3_keeps_metadata_and_processes_optional_wheel_icon(project, defect):
    payload = deepcopy(project)
    wheel = _wheel(
        payload,
        plugin_id="other_adapter" if defect == "bad-identity" else "demo_adapter",
        png=defect != "bad-image",
        corrupt=defect == "bad-deflate",
        animated=defect == "animated",
    )
    payload["ownership"] = {"organization": "AUTO-MAS", "roles": []}
    payload["urls"] = _pypi_files(wheel)

    def read_wheel(url, *, limit, timeout, allow_redirects):
        assert url == payload["urls"][0]["url"]
        assert limit > len(wheel) and timeout > 0 and not allow_redirects
        if defect == "truncated-download":
            raise IncompleteRead(wheel[:100], len(wheel) - 100)
        return wheel

    def icon(source, entry):
        return fetch_icon(source, entry, fetch=read_wheel)

    v3, _ = collect(
        previous=None,
        packages=["auto-mas-demo"],
        get=lambda _: payload,
        icon_loader=icon,
        schema_version=3,
    )
    (entry,) = validate_catalog(v3, expected_version=3)["plugins"]
    assert entry["publisher_organization"] == "auto-mas"
    if defect is None:
        with Image.open(BytesIO(b64decode(entry["icon_png"]))) as image:
            assert image.size == (128, 128)
            assert image.getpixel((0, 0)) == (10, 20, 30, 255)
    else:
        assert entry["icon_png"] is None

    legacy, _ = collect(previous=None, packages=["auto-mas-demo"], get=lambda _: payload)
    projected = build_catalog([{key: entry[key] for key in ENTRY_FIELDS}])
    assert projected["plugins"] == legacy["plugins"]
    assert projected["revision"] == legacy["revision"]
    with pytest.raises(ValueError, match="unsupported catalog schema version"):
        validate_catalog(v3, expected_version=2)
