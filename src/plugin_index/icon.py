"""从 PyPI 发行 wheel 读取可选头像。"""

import base64
import hashlib
import io
import re
import zlib
from email import policy
from email.parser import BytesParser
from http.client import HTTPException
from pathlib import PurePosixPath
from struct import unpack_from
from urllib.parse import urlsplit
from zipfile import BadZipFile, ZipFile

from packaging.utils import parse_wheel_filename
from packaging.version import Version
from PIL import Image

from .http import get_bytes
from .metadata import parse_project
from .protocol import MAX_ICON_BYTES, package_key

_ICON = "auto_mas_icon.png"
_MAX_SOURCE_BYTES = 256 * 1024
_MAX_WHEEL_BYTES = 32 * 1024 * 1024
_MAX_METADATA_BYTES = 1024 * 1024


def _check_static_png(raw: bytes) -> None:
    """Check the canvas dimensions and reject animated chunks before decoding."""
    if (
        len(raw) < 33
        or raw[:16] != b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"
        or not all(0 < edge <= 1024 for edge in unpack_from(">II", raw, 16))
    ):
        raise ValueError("invalid PNG signature or canvas size")
    offset = 8
    while offset + 12 <= len(raw):
        length, chunk = unpack_from(">I4s", raw, offset)
        offset += length + 12
        if offset > len(raw):
            break
        if chunk in {b"acTL", b"fcTL", b"fdAT"}:
            raise ValueError("animated icons are unsupported")
        if chunk == b"IEND" and length == 0 and offset == len(raw):
            return
    raise ValueError("incomplete PNG")


def _read_wheel_icon(wheel: bytes, entry: dict) -> str | None:
    """读取唯一的包根头像并重编码，避免将源文件的附加内容发给客户端。"""
    with ZipFile(io.BytesIO(wheel)) as archive:
        candidates = []
        for member in archive.infolist():
            parts = PurePosixPath(member.filename).parts
            if len(parts) == 2 and parts[0].isidentifier() and parts[1] == _ICON:
                candidates.append(member)
        if not candidates:
            return None
        if len(candidates) != 1 or candidates[0].file_size > _MAX_SOURCE_BYTES:
            raise ValueError("ambiguous or oversized wheel icon")
        metadata_files = [
            info
            for info in archive.infolist()
            if re.fullmatch(r"[^/]+\.dist-info/METADATA", info.filename)
        ]
        if len(metadata_files) != 1 or metadata_files[0].file_size > _MAX_METADATA_BYTES:
            raise ValueError("missing or oversized wheel metadata")
        with archive.open(metadata_files[0]) as stream:
            metadata = BytesParser(policy=policy.default).parsebytes(
                stream.read(_MAX_METADATA_BYTES + 1)
            )
        parsed = parse_project(metadata)
        if parsed is None:
            raise ValueError("wheel does not declare a plugin identity")
        wheel_entry, _ = parsed
        if (
            package_key(wheel_entry["package_name"]) != package_key(entry["package_name"])
            or wheel_entry["plugin_name"] != entry["plugin_name"]
            or Version(wheel_entry["version"]) != Version(entry["version"])
        ):
            raise ValueError("wheel does not match the catalog plugin")
        with archive.open(candidates[0]) as stream:
            raw = stream.read(_MAX_SOURCE_BYTES + 1)
    if len(raw) > _MAX_SOURCE_BYTES:
        raise ValueError("oversized wheel icon")
    _check_static_png(raw)
    with Image.open(io.BytesIO(raw), formats=("PNG",)) as image:
        if max(image.size) > 1024 or getattr(image, "is_animated", False):
            raise ValueError("oversized or animated wheel icon")
        rgba = image.convert("RGBA")
    for size in (128, 96, 64):
        rgba.thumbnail((size, size), Image.Resampling.LANCZOS)
        clean = Image.frombytes("RGBA", rgba.size, rgba.tobytes())
        out = io.BytesIO()
        clean.save(out, format="PNG", optimize=True)
        if len(out.getbuffer()) <= MAX_ICON_BYTES:
            return base64.b64encode(out.getvalue()).decode("ascii")
    raise ValueError("wheel icon could not be reduced to the catalog limit")


def fetch_icon(payload: dict, entry: dict, *, fetch=get_bytes) -> str | None:
    """确定性选择目标版本 wheel，校验 PyPI 文件摘要后只读取头像。"""
    candidates = []
    files = payload.get("urls")
    if not isinstance(files, list):
        return None
    for item in files:
        if not isinstance(item, dict) or item.get("packagetype") != "bdist_wheel":
            continue
        if item.get("yanked") or not isinstance(filename := item.get("filename"), str):
            continue
        try:
            name, version, _, _ = parse_wheel_filename(filename)
        except ValueError:
            continue
        if name == package_key(entry["package_name"]) and version == Version(entry["version"]):
            candidates.append((not filename.endswith("-py3-none-any.whl"), filename, item))
    if not candidates:
        return None
    _, _, item = min(candidates, key=lambda candidate: candidate[:2])
    url = item.get("url")
    digests = item.get("digests")
    digest = digests.get("sha256") if isinstance(digests, dict) else None
    if not isinstance(url, str) or not isinstance(digest, str):
        raise ValueError("missing wheel URL or SHA-256")
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.netloc != "files.pythonhosted.org"
        or parsed.query
        or parsed.fragment
        or not parsed.path.startswith("/packages/")
        or not re.fullmatch("[a-f0-9]{64}", digest)
    ):
        raise ValueError("invalid PyPI wheel URL or SHA-256")
    try:
        content = fetch(url, limit=_MAX_WHEEL_BYTES, timeout=15, allow_redirects=False)
        if hashlib.sha256(content).hexdigest() != digest:
            raise ValueError("PyPI wheel SHA-256 mismatch")
        return _read_wheel_icon(content, entry)
    except (HTTPException, EOFError, BadZipFile, zlib.error, Image.DecompressionBombError) as error:
        raise ValueError("incomplete wheel download or invalid archive or PNG") from error
