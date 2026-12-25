"""Publish plugins.json as a new version in the AUTO-MAS data center."""

import argparse
import hashlib
import json
import logging
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit

from .compliance import load_json_strict
from .http import get_bytes, get_json
from .protocol import (
    ICON_CATEGORY,
    ICON_PROJECT,
    MAX_BYTES,
    MAX_ICON_BYTES,
    license_expression,
    rebuild_inputs,
    validate_catalog,
)

DEFAULT_BASE_URL = "https://data.auto-mas.top"
_REVISION_RE = re.compile(r"^[0-9a-f]{64}$")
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


def validate_icon_target(base_url: str, public_url: str) -> None:
    """头像路径由宿主固定从官方数据站读取，发布目录和上传头像必须同站。"""
    public = urlsplit(public_url)
    if (
        base_url not in {DEFAULT_BASE_URL, DEFAULT_BASE_URL + "/"}
        or f"{public.scheme}://{public.netloc}" != DEFAULT_BASE_URL
    ):
        raise PublishError("catalogs with plugin icons must use the official data-center origin")


def _upload(
    url: str, token: str, content: bytes, change_note: str, *, icon_key: str | None = None
) -> object:
    """通过 curl 追加数据站版本，凭据经标准输入提供，上传请求不自动重试。"""
    # Use the data center's curl -F upload example. curl handles 307/308
    # redirects and multipart replay; never retry an uncertain upload.
    with tempfile.TemporaryDirectory(prefix="automas-publish-") as directory:
        source = Path(directory) / ("icon.png" if icon_key else "plugins.json")
        media_type = "image/png" if icon_key else "application/json"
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
            f"file=@{source};type={media_type}",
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
        if icon_key is not None:
            command[-1:-1] = [
                "--form-string",
                f"project_key={ICON_PROJECT}",
                "--form-string",
                f"category_key={ICON_CATEGORY}",
                "--form-string",
                f"display_name={icon_key}",
                "--form",
                f"cover=@{source};type=image/png",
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


def publish_icon(
    content: bytes, *, token: str, get=get_bytes, upload=_upload, sleep=time.sleep
) -> str:
    """按已生成 PNG 的内容寻址，确认封面可公开读取后才将路径交给目录。"""
    if not token.strip() or "\r" in token or "\n" in token:
        raise PublishError("set AUTOMAS_ICON_TOKEN to a data-center Access Key")
    key = f"png-{hashlib.sha256(content).hexdigest()}"
    path = f"/api/v1/files/{ICON_PROJECT}/{ICON_CATEGORY}/{key}/cover?version_no=1"

    def available() -> bool:
        try:
            actual = get(
                DEFAULT_BASE_URL + path, limit=MAX_ICON_BYTES, timeout=10, content_type="image/png"
            )
        except HTTPError as error:
            if error.code == 404:
                return False
            raise
        if actual != content:
            raise PublishError("public plugin icon does not match the PNG being published")
        return True

    if available():
        return path
    try:
        upload(
            f"{DEFAULT_BASE_URL}/api/v1/user/files",
            token,
            content,
            "AUTO-MAS plugin catalog icon",
            icon_key=key,
        )
    except (HTTPError, PublishError) as error:
        # A lost response or an upload race can still have published this exact key.
        if isinstance(error, HTTPError) and error.code != 409:
            raise
        if available():
            return path
        raise
    for delay in (0, 1, 2):
        if delay:
            sleep(delay)
        if available():
            return path
    raise PublishError("plugin icon upload did not become publicly downloadable")


def _matches(public_url: str, expected: dict, get, replace_revision: str | None = None) -> bool:
    """现场比较公开目录；首次 404 可上传，读取失败时不猜测内容已变化。"""
    try:
        current = get(public_url, timeout=10)
    except HTTPError as error:
        if error.code == 404 and replace_revision is None:
            return False
        raise
    if replace_revision is not None:
        current_revision, _ = rebuild_inputs(current)
        if current_revision == replace_revision and current_revision != expected["revision"]:
            return False
        if current_revision != expected["revision"]:
            raise PublishError("public catalog changed since rebuild; regenerate before uploading")
    return validate_catalog(current)["revision"] == expected["revision"]


def validate_publish_report(
    report: object,
    expected: dict,
    *,
    replace_revision: str | None = None,
) -> None:
    """发布前严格校验采集报告类型、发布资格、预览标记、合规模式、摘要与重建源版本绑定。"""
    if not isinstance(report, dict):
        raise PublishError("collect report must be a JSON object")
    if "error" in report:
        raise PublishError("collect report recorded an error; refusing to publish")
    publishable = report.get("publishable")
    if type(publishable) is not bool or not publishable:
        raise PublishError("collect report is not marked publishable; refusing to publish")
    changed = report.get("changed")
    if type(changed) is not bool:
        raise PublishError("collect report missing boolean changed flag; refusing to publish")
    if "requires_rebuild" in report:
        requires_rebuild = report["requires_rebuild"]
        if type(requires_rebuild) is not bool or requires_rebuild:
            raise PublishError("collect report requires rebuild before publishing")
    if "preview_only" in report:
        preview_only = report["preview_only"]
        if type(preview_only) is not bool or preview_only:
            raise PublishError("catalog is marked preview_only; refusing to publish")
    if "compliance_preview_only" in report:
        compliance_preview_only = report["compliance_preview_only"]
        if type(compliance_preview_only) is not bool or compliance_preview_only:
            raise PublishError(
                "catalog is marked compliance_preview_only (enforce preview); refusing to publish"
            )
    compliance_mode = report.get("compliance_mode")
    if compliance_mode == "enforce":
        raise PublishError("catalog was generated in enforce preview mode; refusing to publish")
    if not isinstance(compliance_mode, str) or compliance_mode not in {"off", "report"}:
        raise PublishError(
            "collect report missing valid compliance_mode ('off' or 'report'); refusing to publish"
        )
    compliance = report.get("compliance")
    if compliance_mode == "off":
        if compliance is not None:
            raise PublishError("collect report with compliance_mode='off' cannot carry compliance")
    else:
        if not isinstance(compliance, dict):
            raise PublishError("collect report with compliance_mode='report' missing compliance")
        if compliance.get("mode") != "report":
            raise PublishError("collect report compliance.mode mismatch; refusing to publish")
        comp_status = compliance.get("status")
        if not isinstance(comp_status, str) or comp_status not in {"completed", "not_run"}:
            raise PublishError(
                "collect report compliance.status must be 'completed' or 'not_run'; "
                "refusing to publish"
            )
    catalog_revision = report.get("catalog_revision")
    if (
        not isinstance(catalog_revision, str)
        or not _REVISION_RE.fullmatch(catalog_revision)
        or catalog_revision != expected["revision"]
    ):
        raise PublishError(
            "collect report catalog_revision does not match plugins.json; refusing to publish"
        )
    source_revision = report.get("source_revision")
    if source_revision is not None and (
        not isinstance(source_revision, str) or not _REVISION_RE.fullmatch(source_revision)
    ):
        raise PublishError("collect report has invalid source_revision")
    if replace_revision is not None:
        if not isinstance(replace_revision, str) or not _REVISION_RE.fullmatch(replace_revision):
            raise PublishError("replace_revision must be a 64-char hex SHA-256 digest")
        if source_revision != replace_revision:
            raise PublishError(
                "replace_revision does not match collect report source_revision; "
                "refusing to publish"
            )
    if source_revision is not None and replace_revision is None:
        raise PublishError(
            "collect report carries source_revision and requires matching --replace-revision"
        )


def publish(
    content: bytes,
    *,
    file_id: int,
    public_url: str,
    token: str,
    report: object = None,
    base_url: str = DEFAULT_BASE_URL,
    change_note: str = "AUTO-MAS plugin catalog",
    replace_revision: str | None = None,
    get=None,
    upload=None,
    sleep=None,
) -> dict:
    """公开内容一致时跳过上传，否则只提交一次新版本并核对公开下载内容。"""
    get = get_json if get is None else get
    upload = _upload if upload is None else upload
    sleep = time.sleep if sleep is None else sleep
    base_url = validate_target(base_url, public_url, file_id)
    if not token.strip() or "\r" in token or "\n" in token:
        raise PublishError("set the AUTOMAS_TOKEN Actions secret to a data-center Access Key")
    if len(content) > MAX_BYTES:
        raise PublishError("status document exceeds size limit")
    expected = validate_catalog(load_json_strict(content.decode("utf-8-sig")))
    validate_publish_report(report, expected, replace_revision=replace_revision)
    for entry in expected["plugins"]:
        if entry["license"] != license_expression(entry["license"]):
            raise PublishError(f"{entry['package_name']}: invalid license expression in catalog")
    if any(entry.get("icon_png") is not None for entry in expected["plugins"]):
        validate_icon_target(base_url, public_url)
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
    parser.add_argument("--report", type=Path, default=Path("collect-report.json"))
    parser.add_argument(
        "--base-url", default=os.environ.get("AUTOMAS_BASE_URL") or DEFAULT_BASE_URL
    )
    parser.add_argument("--file-id", type=int, default=os.environ.get("AUTOMAS_FILE_ID") or None)
    parser.add_argument("--public-url", default=os.environ.get("AUTOMAS_PUBLIC_URL", ""))
    parser.add_argument("--change-note", default="AUTO-MAS plugin catalog")
    parser.add_argument("--replace-revision", help="仅替换本次全量重建读取的目录")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        if args.file_id is None or not args.public_url:
            raise PublishError(
                "set the AUTOMAS_FILE_ID and AUTOMAS_PUBLIC_URL repository variables"
            )
        if not args.report.is_file():
            raise PublishError(f"collect report not found: {args.report}")
        try:
            report_doc = load_json_strict(args.report.read_text(encoding="utf-8-sig"))
        except ValueError as exc:
            raise PublishError(f"collect report is not valid JSON: {exc}") from None
        result = publish(
            args.source.read_bytes(),
            file_id=args.file_id,
            public_url=args.public_url,
            token=os.environ.get("AUTOMAS_TOKEN", ""),
            base_url=args.base_url,
            change_note=args.change_note,
            replace_revision=args.replace_revision,
            report=report_doc,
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
