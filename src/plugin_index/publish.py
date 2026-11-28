"""Publish plugins.json as a new version in the AUTO-MAS data center."""

import argparse
import json
import logging
import os
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit

from .http import get_json
from .protocol import MAX_BYTES, rebuild_inputs, validate_catalog

DEFAULT_BASE_URL = "https://data.auto-mas.top"
_V3_DOWNLOAD_PATH = "/api/v1/files/auto-mas/Client/plugins-v3/download"
log = logging.getLogger(__name__)


class PublishError(ValueError):
    pass


def _display_url(url: str, token: str) -> str:
    """Log redirect locations without credentials, query strings or fragments."""
    try:
        parts = urlsplit(url)
        origin = f"{parts.scheme}://{parts.hostname}" if parts.hostname else ""
        if parts.port is not None:
            origin += f":{parts.port}"
        display = origin + parts.path
    except ValueError:
        return "<invalid URL>"
    if token:
        display = display.replace(token, "***").replace(quote(token, safe=""), "***")
    return display


def validate_target(base_url: str, public_url: str, file_id: int) -> str:
    """校验同站 HTTPS 上传目标、公开下载地址与文件 ID，防止误发布到其他文件。"""
    base = urlsplit(base_url)
    public = urlsplit(public_url)
    if (
        base.scheme != "https"
        or not base.hostname
        or base.username
        or base.password
        or base.path not in {"", "/"}
        or base.query
        or base.fragment
    ):
        raise PublishError("AUTOMAS_BASE_URL must be an HTTPS origin")
    if (
        public.scheme != "https"
        or public.netloc != base.netloc
        or public.username
        or public.password
        or public.query
        or public.fragment
        or not public.path.startswith("/api/v1/files/")
        or not public.path.endswith("/download")
    ):
        raise PublishError("AUTOMAS_PUBLIC_URL must be the unversioned public download URL")
    if type(file_id) is not int or file_id < 1:
        raise PublishError("AUTOMAS_FILE_ID must be a positive integer")
    return base_url.rstrip("/")


def _upload(url: str, token: str, content: bytes, change_note: str) -> object:
    """通过 curl 追加数据站版本，凭据经标准输入提供，上传请求不自动重试。"""
    # Use the data center's curl -F upload example. curl handles 307/308
    # redirects and multipart replay; never retry an uncertain upload.
    with tempfile.TemporaryDirectory(prefix="automas-publish-") as directory:
        source = Path(directory) / "plugins.json"
        response = Path(directory) / "response.json"
        cookies = Path(directory) / "cookies.txt"
        source.write_bytes(content)
        command = [
            "curl",
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--location-trusted",
            "--max-redirs",
            "5",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-time",
            "30",
            "--max-filesize",
            str(MAX_BYTES),
            "--request",
            "POST",
            "--config",
            "-",
            "--form",
            f"file=@{source};type=application/json",
            "--form-string",
            f"change_note={change_note}",
            "--cookie",
            str(cookies),
            "--cookie-jar",
            str(cookies),
            "--output",
            str(response),
            "--write-out",
            "%{http_code}\n%{url_effective}\n%{num_redirects}",
            url,
        ]
        # Supply Authorization through stdin, keeping the token out of command
        # arguments and logs. The trusted data-center gateway redirects to its
        # data node; retain the machine credential across that HTTPS redirect.
        config = "header = " + json.dumps(f"Authorization: Bearer {token}") + "\n"
        try:
            result = subprocess.run(
                command, input=config, text=True, capture_output=True, timeout=35, check=False
            )
        except subprocess.TimeoutExpired:
            raise PublishError("curl upload timed out") from None
        fields = result.stdout.splitlines()
        status = int(fields[0]) if fields and fields[0].isdigit() else 0
        destination = _display_url(fields[1], token) if len(fields) > 1 else ""
        redirects = fields[2] if len(fields) > 2 and fields[2].isdigit() else "unknown"
        if redirects != "0":
            log.info("curl upload redirects=%s; destination=%r", redirects, destination)
        if status >= 400:
            raise HTTPError(url, status, "data-center upload failed", {}, None)
        if result.returncode or not 200 <= status < 300:
            raise PublishError(
                f"curl upload failed (exit {result.returncode}; HTTP {status}; "
                f"redirects={redirects}; destination={destination!r})"
            )
        with response.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise PublishError("upload response exceeds size limit")
    return json.loads(raw.decode("utf-8-sig"))


def _matches(public_url: str, expected: dict, get, replace_revision: str | None = None) -> bool:
    """现场比较公开目录；首次 404 可上传，读取失败时不猜测内容已变化。"""
    try:
        current = get(public_url, timeout=10)
    except HTTPError as error:
        if error.code == 404 and replace_revision is None and expected["schema_version"] == 2:
            return False
        raise
    if replace_revision is not None:
        current_revision, _ = rebuild_inputs(current)
        if current_revision == replace_revision and current_revision != expected["revision"]:
            return False
        if current_revision != expected["revision"]:
            raise PublishError("public catalog changed since rebuild; regenerate before uploading")
    return (
        validate_catalog(current, expected_version=expected["schema_version"])["revision"]
        == expected["revision"]
    )


def publish(
    content: bytes,
    *,
    file_id: int,
    public_url: str,
    token: str,
    base_url: str = DEFAULT_BASE_URL,
    change_note: str = "AUTO-MAS plugin catalog",
    replace_revision: str | None = None,
    schema_version: int = 2,
    legacy_file_id: int | None = None,
    get=get_json,
    upload=_upload,
    sleep=time.sleep,
) -> dict:
    """公开内容一致时跳过上传，否则只提交一次新版本并核对公开下载内容。"""
    base_url = validate_target(base_url, public_url, file_id)
    if schema_version == 3:
        if type(legacy_file_id) is not int or legacy_file_id < 1:
            raise PublishError("v3 publication requires the existing v2 file ID")
        if file_id == legacy_file_id:
            raise PublishError("v3 publication cannot use the v2 file ID")
        if urlsplit(public_url).path != _V3_DOWNLOAD_PATH:
            raise PublishError("v3 publication must target the dedicated plugins-v3 download URL")
        if replace_revision is not None:
            raise PublishError("v3 publication requires an existing v3 snapshot")
    if not token.strip() or "\r" in token or "\n" in token:
        raise PublishError("set the AUTOMAS_TOKEN Actions secret to a data-center Access Key")
    if len(content) > MAX_BYTES:
        raise PublishError("status document exceeds size limit")
    expected = validate_catalog(
        json.loads(content.decode("utf-8-sig")), expected_version=schema_version
    )
    if _matches(public_url, expected, get, replace_revision):
        return {"state": "unchanged", "public_url": public_url}

    version_no = None
    try:
        response = upload(
            f"{base_url}/api/v1/user/files/{file_id}/versions", token, content, change_note
        )
    except HTTPError as exc:
        if exc.code != 409:
            # Do not echo headers, tokens or an arbitrary upstream response body.
            raise PublishError(f"data-center upload failed (HTTP {exc.code})") from None
        # The API returns 409 for duplicate content, including pending versions.
        # Only an exact public read-back can make this a successful retry.
    else:
        if (
            not isinstance(response, dict)
            or type(response.get("code")) is not int
            or response["code"] != 0
            or not isinstance(response.get("data"), dict)
        ):
            raise PublishError("data center returned an invalid upload response")
        data = response["data"]
        if data.get("id") != file_id:
            raise PublishError("upload response has an unexpected file ID")
        keys = [data.get(key) for key in ("project_key", "category_key", "file_key")]
        if any(not isinstance(key, str) or not key for key in keys):
            raise PublishError("upload response is missing the public file location")
        actual_url = base_url + "/api/v1/files/" + "/".join(quote(k, safe="") for k in keys)
        if actual_url + "/download" != public_url:
            raise PublishError("AUTOMAS_PUBLIC_URL does not match the uploaded file")
        version = data.get("version")
        if not isinstance(version, dict):
            raise PublishError("upload response is missing version information")
        version_no = version.get("version_no")
        if (
            type(version_no) is not int
            or version_no < 1
            or version.get("review_status") != "approved"
            or data.get("published_version_no") != version_no
        ):
            raise PublishError(
                "version was uploaded but is not published; "
                "the current backend auto-publishes only uploads by an admin account"
            )

    # Check the same stable URL clients use, without a cache-busting query.
    # A CDN still serving an old version must not be reported as synchronized.
    for attempt in range(6):
        if _matches(public_url, expected, get, replace_revision):
            return {"state": "published", "version_no": version_no, "public_url": public_url}
        if attempt < 5:
            sleep(5)
    raise PublishError(
        "public download does not match plugins.json; check publication and CDN cache"
    )


def main() -> int:
    """读取上传配置并发布本轮生成文件，失败时保留本地结果供重试。"""
    parser = argparse.ArgumentParser(description="Synchronize plugins.json to data.auto-mas.top")
    parser.add_argument("--source", type=Path, default=Path("api/v1/plugins.json"))
    parser.add_argument(
        "--base-url", default=os.environ.get("AUTOMAS_BASE_URL") or DEFAULT_BASE_URL
    )
    parser.add_argument("--file-id", type=int, default=os.environ.get("AUTOMAS_FILE_ID") or None)
    parser.add_argument("--public-url", default=os.environ.get("AUTOMAS_PUBLIC_URL", ""))
    parser.add_argument("--change-note", default="AUTO-MAS plugin catalog")
    parser.add_argument("--schema-version", type=int, choices=(2, 3), default=2)
    parser.add_argument(
        "--legacy-file-id", type=int, default=os.environ.get("AUTOMAS_V2_FILE_ID") or None
    )
    parser.add_argument("--replace-revision", help="仅替换本次全量重建读取的目录")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        if args.file_id is None or not args.public_url:
            raise PublishError(
                "set the AUTOMAS_FILE_ID and AUTOMAS_PUBLIC_URL repository variables"
            )
        result = publish(
            args.source.read_bytes(),
            file_id=args.file_id,
            public_url=args.public_url,
            token=os.environ.get("AUTOMAS_TOKEN", ""),
            base_url=args.base_url,
            change_note=args.change_note,
            replace_revision=args.replace_revision,
            schema_version=args.schema_version,
            legacy_file_id=args.legacy_file_id,
        )
    except (OSError, ValueError, TypeError) as exc:
        # Exception text from socket/TLS implementations could contain request
        # information; only our own controlled errors are suitable for logs.
        detail = str(exc) if isinstance(exc, PublishError) else type(exc).__name__
        log.error("Synchronization failed: %s", detail)
        return 1
    log.info("Synchronization %s: %s", result["state"], result["public_url"])
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as stream:
            stream.write(f"\nData center: **{result['state']}** — {result['public_url']}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
