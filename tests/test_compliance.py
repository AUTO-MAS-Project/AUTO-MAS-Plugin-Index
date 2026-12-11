"""市场侧合规复跑、SHA-256 绑定与准入策略的回归测试。"""

import hashlib
import json
import os
import subprocess
import sys
import venv
import zipfile
from copy import deepcopy
from email.message import Message
from io import BytesIO
from pathlib import Path
from urllib.response import addinfourl

import pytest

from plugin_index import http as http_mod
from plugin_index.collect import collect, main
from plugin_index.compliance import (
    TARGET_PYTHON_VERSION,
    AllowArtifact,
    CompliancePolicy,
    PackageComplianceResult,
    abspath_no_symlink,
    download_verified_wheels,
    evaluate_package,
    load_json_strict,
    resolve_candidate_origin,
    resolve_target_python_version,
    resolve_wheel_target_platforms,
    select_target_wheels,
    verify_host_repo,
)

HOST_SHA = "ccc1f715ef847e853fe850b03a571a0308a37f8c"
SAMPLE_SHA = "a" * 64
SAMPLE_SHA_2 = "b" * 64


def _zip_wheel_bytes(label: str = "demo") -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(f"{label}/__init__.py", "# wheel fixture\n")
    return buf.getvalue()


def _init_fake_host_repo(host_dir: Path, script_body: str) -> str:
    """初始化带真实 .git 提交的隔离宿主目录，用于端到端验证 verify_host_repo。"""
    script = host_dir / "scripts" / "plugin_compliance_check.py"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(script_body, encoding="utf-8")
    (host_dir / ".python-version").write_text("3.12.13\n", encoding="utf-8")
    subprocess.run(["git", "init", str(host_dir)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(host_dir), "config", "user.email", "ci@example.com"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(host_dir), "config", "user.name", "CI"],
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "-C", str(host_dir), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(host_dir), "commit", "-m", "init"],
        check=True,
        capture_output=True,
    )
    return subprocess.run(
        ["git", "-C", str(host_dir), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _host_report(
    *,
    sha256: str,
    filename: str = "auto_mas_demo-1.0.0-py3-none-any.whl",
    plugin_id: str | None = "demo",
    package_name: str | None = "auto-mas-demo",
    version: str | None = "1.0.0",
    candidate_origin: str = "community",
    enforcement_mode: str = "enforce-new",
    blocked: bool = False,
    static_status: str | None = None,
    findings: list[dict] | None = None,
    rule_coverage: dict[str, str] | None = None,
    host_commit: str = HOST_SHA,
    host_core_version: str = "5.10.0b2",
    tool_error: bool = False,
) -> dict:
    resolved_static = static_status or ("FAIL" if blocked else "PASS")
    prov: dict[str, object] = {
        "path": f"/tmp/{filename}",
        "wheel_sha256": sha256,
        "plugin_id": plugin_id,
        "package_name": package_name,
        "version": version,
    }
    coverage = (
        rule_coverage
        if rule_coverage is not None
        else {
            "BASE-S01": "PASS",
            "BASE-S14": "FAIL" if resolved_static == "FAIL" else "PASS",
        }
    )
    return {
        "host_commit": host_commit,
        "host_core_version": host_core_version,
        "candidate_origin": candidate_origin,
        "enforcement_mode": enforcement_mode,
        "tool_error": tool_error,
        "blocked": blocked,
        "stage_status": {
            "static": resolved_static,
            "runtime": "NOT_RUN",
        },
        "rule_coverage": coverage,
        "provenance": [prov],
        "findings": findings or [],
    }


def _policy(mode: str = "report", **extra) -> CompliancePolicy:
    return CompliancePolicy.from_config(
        {
            "host_repository": "AUTO-MAS-Project/AUTO-MAS",
            "host_commit": HOST_SHA,
            "mode": mode,
            "enforcement": "enforce-new",
            "release_mode": False,
            "official_organizations": ["auto-mas"],
            "official_packages": [],
            "allow_artifacts": [],
            **extra,
        }
    )


def test_compliance_policy_config_validation() -> None:
    cfg_path = Path(__file__).parents[1] / "config" / "compliance.json"
    policy = CompliancePolicy.from_config(json.loads(cfg_path.read_text(encoding="utf-8")))
    assert policy.host_repository == "AUTO-MAS-Project/AUTO-MAS"
    assert len(policy.host_commit) == 40
    assert policy.mode == "report"
    assert "auto-mas" in policy.official_organizations

    with pytest.raises(ValueError, match="40-char"):
        CompliancePolicy.from_config(
            {"host_repository": "AUTO-MAS-Project/AUTO-MAS", "host_commit": "dev"}
        )

    with pytest.raises(ValueError, match="64-char"):
        CompliancePolicy.from_config(
            {
                "host_repository": "AUTO-MAS-Project/AUTO-MAS",
                "host_commit": HOST_SHA,
                "allow_artifacts": [{"sha256": "deadbeef", "reason": "test"}],
            }
        )


def test_select_target_wheels_checks_all_non_yanked_files_and_rejects_bad_urls() -> None:
    entry = {"package_name": "auto-mas-demo", "plugin_name": "demo", "version": "1.0.0"}
    payload = {
        "urls": [
            {
                "packagetype": "sdist",
                "filename": "auto_mas_demo-1.0.0.tar.gz",
                "url": "https://files.pythonhosted.org/packages/x/auto_mas_demo-1.0.0.tar.gz",
                "digests": {"sha256": SAMPLE_SHA},
                "yanked": False,
            },
            {
                "packagetype": "bdist_wheel",
                "filename": "auto_mas_demo-1.0.0-py3-none-win_amd64.whl",
                "url": "https://files.pythonhosted.org/packages/x/auto_mas_demo-1.0.0-py3-none-win_amd64.whl",
                "digests": {"sha256": SAMPLE_SHA},
                "yanked": False,
            },
            {
                "packagetype": "bdist_wheel",
                "filename": "auto_mas_demo-1.0.0-py3-none-manylinux_2_17_x86_64.whl",
                "url": "https://files.pythonhosted.org/packages/x/auto_mas_demo-1.0.0-py3-none-manylinux_2_17_x86_64.whl",
                "digests": {"sha256": SAMPLE_SHA_2},
                "yanked": False,
            },
            {
                "packagetype": "bdist_wheel",
                "filename": "auto_mas_demo-1.0.0-py3-none-any.whl",
                "url": "https://files.pythonhosted.org/packages/x/auto_mas_demo-1.0.0-py3-none-any.whl",
                "digests": {"sha256": SAMPLE_SHA},
                "yanked": True,
            },
        ]
    }
    specs = select_target_wheels(payload, entry)
    assert [spec.filename for spec in specs] == [
        "auto_mas_demo-1.0.0-py3-none-manylinux_2_17_x86_64.whl",
        "auto_mas_demo-1.0.0-py3-none-win_amd64.whl",
    ]

    bad_payload = {
        "urls": [
            {
                "packagetype": "bdist_wheel",
                "filename": "auto_mas_demo-1.0.0-py3-none-any.whl",
                "url": "https://evil.example/packages/auto_mas_demo-1.0.0-py3-none-any.whl",
                "digests": {"sha256": SAMPLE_SHA},
                "yanked": False,
            }
        ]
    }
    with pytest.raises(ValueError, match="invalid PyPI wheel URL"):
        select_target_wheels(bad_payload, entry)


def test_download_verified_wheels_detects_digest_mismatch(tmp_path: Path) -> None:
    content = _zip_wheel_bytes("download-demo")
    digest = hashlib.sha256(content).hexdigest()
    entry = {"package_name": "auto-mas-demo", "plugin_name": "demo", "version": "1.0.0"}
    payload = {
        "urls": [
            {
                "packagetype": "bdist_wheel",
                "filename": "auto_mas_demo-1.0.0-py3-none-any.whl",
                "url": "https://files.pythonhosted.org/packages/a/auto_mas_demo-1.0.0-py3-none-any.whl",
                "digests": {"sha256": digest},
                "yanked": False,
            }
        ]
    }
    specs = select_target_wheels(payload, entry)
    verified = download_verified_wheels(specs, tmp_path, fetch=lambda *_, **__: content)
    assert len(verified) == 1
    assert verified[0].sha256 == digest
    assert verified[0].path.read_bytes() == content

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        download_verified_wheels(specs, tmp_path, fetch=lambda *_, **__: b"tampered")

    bad_zip = b"not-a-zip"
    bad_payload = deepcopy(payload)
    bad_payload["urls"][0]["digests"]["sha256"] = hashlib.sha256(bad_zip).hexdigest()
    with pytest.raises(ValueError, match="not a valid zip archive"):
        download_verified_wheels(
            select_target_wheels(bad_payload, entry), tmp_path, fetch=lambda *_, **__: bad_zip
        )


def test_resolve_candidate_origin_and_host_commit_and_provenance_checks(tmp_path: Path) -> None:
    policy = _policy(
        mode="enforce",
        official_packages=["auto-mas-special"],
        allow_artifacts=[{"sha256": SAMPLE_SHA, "reason": "maintainer approved"}],
    )
    assert (
        resolve_candidate_origin(
            policy, {"package_name": "auto-mas-a", "publisher_organization": "auto-mas"}
        )
        == "official"
    )
    assert resolve_candidate_origin(policy, {"package_name": "auto-mas-special"}) == "official"
    assert resolve_candidate_origin(policy, {"package_name": "community-plugin"}) == "community"

    raw = _zip_wheel_bytes("community")
    digest = hashlib.sha256(raw).hexdigest()
    policy = _policy(
        mode="enforce",
        allow_artifacts=[{"sha256": digest, "reason": "approved native dll"}],
    )
    entry = {"package_name": "community-plugin", "plugin_name": "community", "version": "1.0.0"}
    payload = {
        "urls": [
            {
                "packagetype": "bdist_wheel",
                "filename": "community_plugin-1.0.0-py3-none-any.whl",
                "url": "https://files.pythonhosted.org/packages/x/community_plugin-1.0.0-py3-none-any.whl",
                "digests": {"sha256": digest},
                "yanked": False,
            }
        ]
    }
    captured: dict = {}

    def fake_runner(**kwargs) -> dict:
        captured.update(kwargs)
        wheel = kwargs["wheels"][0]
        return _host_report(
            sha256=digest,
            filename=wheel.filename,
            plugin_id="community",
            package_name="community-plugin",
            version="1.0.0",
        )

    result = evaluate_package(
        payload,
        entry,
        policy=policy,
        host_repo=tmp_path,
        fetch=lambda *_, **__: raw,
        runner=fake_runner,
    )
    assert result.status == "pass"
    assert result.candidate_origin == "community"
    assert result.host_core_version == "5.10.0b2"
    assert len(result.wheel_checks) == 2
    assert captured["allowlisted"] == [AllowArtifact(sha256=digest, reason="approved native dll")]

    # 若宿主报告里的 host_commit 与配置策略不一致，必须按工具故障拦截，不得签发通过证据
    wrong_host = evaluate_package(
        payload,
        entry,
        policy=policy,
        host_repo=tmp_path,
        fetch=lambda *_, **__: raw,
        runner=lambda **_: _host_report(sha256=digest, host_commit="0" * 40),
    )
    assert wrong_host.status == "error"
    assert wrong_host.tool_error is True
    assert "commit mismatch" in (wrong_host.error or "")

    # 若宿主报告里的 wheel_sha256 与实际下载文件不一致，必须报错而不是放行
    mismatch = evaluate_package(
        payload,
        entry,
        policy=policy,
        host_repo=tmp_path,
        fetch=lambda *_, **__: raw,
        runner=lambda **_: _host_report(sha256=SAMPLE_SHA),
    )
    assert mismatch.status == "error"
    assert mismatch.tool_error is True


def test_abspath_no_symlink_preserves_symlink_path(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert abspath_no_symlink(Path("python3")) == "python3"
    rel = Path("rel-host/.venv/bin/python")
    assert abspath_no_symlink(rel) == os.path.abspath(str(rel))

    base = tmp_path / "base-python"
    base.write_text("base", encoding="utf-8")
    link = tmp_path / "rel-host" / ".venv" / "bin" / "python"
    link.parent.mkdir(parents=True)
    try:
        os.symlink(base, link)
    except OSError:
        return
    resolved = abspath_no_symlink(rel)
    assert resolved == os.path.abspath(str(link))
    assert resolved != str(base.resolve())


def test_multi_wheel_checked_individually_and_cross_os_platform_tags(tmp_path: Path) -> None:
    assert resolve_wheel_target_platforms("auto_mas_demo-1.0.0-py3-none-any.whl") == (
        "win_amd64",
        "linux_x86_64",
    )
    assert resolve_wheel_target_platforms("auto_mas_demo-1.0.0-py311-none-any.whl") == (
        "win_amd64",
        "linux_x86_64",
    )
    assert resolve_wheel_target_platforms("auto_mas_demo-1.0.0-py3-none-win_amd64.whl") == (
        "win_amd64",
    )
    assert resolve_wheel_target_platforms(
        "auto_mas_demo-1.0.0-cp312-cp312-manylinux_2_17_aarch64.whl"
    ) == ("linux_aarch64",)
    assert resolve_wheel_target_platforms(
        "auto_mas_demo-1.0.0-cp312-cp312-manylinux_2_28_x86_64.whl"
    ) == ("linux_x86_64",)
    assert (
        resolve_wheel_target_platforms("auto_mas_demo-1.0.0-cp312-cp312-manylinux_2_31_x86_64.whl")
        == ()
    )
    assert resolve_wheel_target_platforms(
        "auto_mas_demo-1.0.0-cp312-cp312-macosx_11_0_universal2.whl"
    ) == ("macosx_x86_64", "macosx_arm64")
    assert resolve_wheel_target_platforms("auto_mas_demo-1.0.0-cp311-cp311-win_amd64.whl") == ()
    assert resolve_wheel_target_platforms("auto_mas_demo-1.0.0-cp311-cp311-win32.whl") == ()

    win_bytes = _zip_wheel_bytes("win")
    arm_bytes = _zip_wheel_bytes("arm")
    win_sha = hashlib.sha256(win_bytes).hexdigest()
    arm_sha = hashlib.sha256(arm_bytes).hexdigest()
    entry = {"package_name": "auto-mas-demo", "plugin_name": "demo", "version": "1.0.0"}
    payload = {
        "urls": [
            {
                "packagetype": "bdist_wheel",
                "filename": "auto_mas_demo-1.0.0-py3-none-win_amd64.whl",
                "url": "https://files.pythonhosted.org/packages/w/auto_mas_demo-1.0.0-py3-none-win_amd64.whl",
                "digests": {"sha256": win_sha},
                "yanked": False,
            },
            {
                "packagetype": "bdist_wheel",
                "filename": "auto_mas_demo-1.0.0-cp312-cp312-manylinux_2_17_aarch64.whl",
                "url": "https://files.pythonhosted.org/packages/l/auto_mas_demo-1.0.0-cp312-cp312-manylinux_2_17_aarch64.whl",
                "digests": {"sha256": arm_sha},
                "yanked": False,
            },
        ]
    }
    calls: list[tuple[list[str], str | None]] = []

    def runner(**kwargs) -> dict:
        wheels = kwargs["wheels"]
        target_platform = kwargs["target_platform"]
        calls.append(([w.filename for w in wheels], target_platform))
        (wheel,) = wheels
        return _host_report(
            sha256=wheel.sha256,
            filename=wheel.filename,
            plugin_id="demo",
            package_name="auto-mas-demo",
            version="1.0.0",
        )

    def fetch(url, **_):
        return win_bytes if "win_amd64" in url else arm_bytes

    result = evaluate_package(
        payload,
        entry,
        policy=_policy("enforce"),
        host_repo=tmp_path,
        fetch=fetch,
        runner=runner,
    )
    assert calls == [
        (["auto_mas_demo-1.0.0-cp312-cp312-manylinux_2_17_aarch64.whl"], "linux_aarch64"),
        (["auto_mas_demo-1.0.0-py3-none-win_amd64.whl"], "win_amd64"),
    ]
    assert result.status == "pass"
    assert result.blocked is False

    # 纯 Python wheel 需同时按 win_amd64 与 linux_x86_64 复跑，确保 Windows 条件依赖冲突被检出
    pure_bytes = _zip_wheel_bytes("pure")
    pure_sha = hashlib.sha256(pure_bytes).hexdigest()
    pure_payload = {
        "urls": [
            {
                "packagetype": "bdist_wheel",
                "filename": "auto_mas_demo-1.0.0-py3-none-any.whl",
                "url": "https://files.pythonhosted.org/packages/p/auto_mas_demo-1.0.0-py3-none-any.whl",
                "digests": {"sha256": pure_sha},
                "yanked": False,
            }
        ]
    }
    pure_targets: list[str | None] = []

    def pure_runner(**kwargs) -> dict:
        target = kwargs["target_platform"]
        pure_targets.append(target)
        wheel = kwargs["wheels"][0]
        if target == "win_amd64":
            return _host_report(
                sha256=wheel.sha256,
                filename=wheel.filename,
                blocked=True,
                findings=[
                    {
                        "rule": "BASE-S03",
                        "category": "CORE_DEPENDENCY_CONFLICT",
                        "severity": "BLOCKER",
                        "error": "win32 conditional dependency conflict",
                    }
                ],
            )
        return _host_report(sha256=wheel.sha256, filename=wheel.filename)

    pure_result = evaluate_package(
        pure_payload,
        entry,
        policy=_policy("enforce"),
        host_repo=tmp_path,
        fetch=lambda *_, **__: pure_bytes,
        runner=pure_runner,
    )
    assert pure_targets == ["win_amd64", "linux_x86_64"]
    assert pure_result.status == "fail"
    assert pure_result.blocked is True
    assert pure_result.blocking_rules == ("BASE-S03",)

    # 不受支持的目标平台（例如 cp311-win32）由市场确定阻断，不误记为支持目标或拖入宿主工具错
    bad_bytes = _zip_wheel_bytes("unsupported")
    bad_sha = hashlib.sha256(bad_bytes).hexdigest()
    bad_payload = {
        "urls": [
            {
                "packagetype": "bdist_wheel",
                "filename": "auto_mas_demo-1.0.0-cp311-cp311-win32.whl",
                "url": "https://files.pythonhosted.org/packages/b/auto_mas_demo-1.0.0-cp311-cp311-win32.whl",
                "digests": {"sha256": bad_sha},
                "yanked": False,
            }
        ]
    }
    bad_result = evaluate_package(
        bad_payload,
        entry,
        policy=_policy("enforce"),
        host_repo=tmp_path,
        fetch=lambda *_, **__: bad_bytes,
        runner=lambda **_: pytest.fail("unsupported wheel should fail deterministically"),
    )
    assert bad_result.status == "fail"
    assert bad_result.blocked is True
    assert bad_result.blocking_rules == ("BASE-S03",)
    assert bad_result.checked_targets == ()
    assert bad_result.wheel_checks[0]["supported_target"] is False
    assert bad_result.wheel_checks[0]["target_platform"] is None


def test_cli_preview_with_relative_host_paths_produces_catalog_and_evidence(
    project, tmp_path: Path, monkeypatch
) -> None:
    """用真实 CLI 入口 + 真实虚拟环境相对路径走通采集、venv 激活与多目标平台复跑。"""
    monkeypatch.chdir(tmp_path)
    host_dir = Path("rel-host")
    targets_log = tmp_path / "invoked-targets.log"
    pkg_payload = deepcopy(project)
    pkg_version = pkg_payload["info"]["version"]
    script_body = (
        "import hashlib, json, subprocess, sys\n"
        "from pathlib import Path\n"
        "expected_venv = (Path.cwd() / '.venv').resolve()\n"
        "actual_prefix = Path(sys.prefix).resolve()\n"
        "assert actual_prefix == expected_venv, (actual_prefix, expected_venv)\n"
        "args = sys.argv[1:]\n"
        "wheel = Path(args[0])\n"
        "assert '--python-version' in args\n"
        "assert args[args.index('--python-version') + 1] == '3.12.13'\n"
        "target = args[args.index('--target-platform') + 1]\n"
        "origin = args[args.index('--candidate-origin') + 1]\n"
        "enforcement = args[args.index('--enforcement') + 1]\n"
        f"with open({str(targets_log)!r}, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(target + '\\n')\n"
        "sha = hashlib.sha256(wheel.read_bytes()).hexdigest()\n"
        "commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()\n"
        "print(json.dumps({'host_commit': commit, 'host_core_version': '5.10.0b2', "
        "'candidate_origin': origin, 'enforcement_mode': enforcement, "
        "'tool_error': False, 'blocked': False, "
        "'stage_status': {'static': 'PASS', 'runtime': 'NOT_RUN'}, "
        "'rule_coverage': {'BASE-S01': 'PASS', 'BASE-S14': 'PASS'}, "
        f"'provenance': [{{'path': wheel.as_posix(), 'wheel_sha256': sha, "
        "'plugin_id': 'demo_adapter', 'package_name': 'auto-mas-demo', "
        f"'version': {pkg_version!r}}}], "
        "'findings': []}))\n"
    )
    host_sha = _init_fake_host_repo(host_dir, script_body)
    venv_dir = host_dir / ".venv"
    venv.EnvBuilder(symlinks=(os.name != "nt"), with_pip=False).create(venv_dir)
    rel_python = (
        venv_dir / "Scripts" / "python.exe" if os.name == "nt" else venv_dir / "bin" / "python"
    )

    wheel_bytes = _zip_wheel_bytes("real-cli")
    wheel_sha = hashlib.sha256(wheel_bytes).hexdigest()
    pkg_payload["urls"] = [
        {
            "packagetype": "bdist_wheel",
            "filename": f"auto_mas_demo-{pkg_version}-py3-none-any.whl",
            "url": (
                "https://files.pythonhosted.org/packages/x/"
                f"auto_mas_demo-{pkg_version}-py3-none-any.whl"
            ),
            "digests": {"sha256": wheel_sha},
            "yanked": False,
        }
    ]

    (tmp_path / "packages.json").write_text('["auto-mas-demo"]', encoding="utf-8")
    (tmp_path / "blacklist.json").write_text(
        '{"packages": [], "pypi_users": [], "pypi_organizations": []}', encoding="utf-8"
    )
    (tmp_path / "compliance.json").write_text(
        json.dumps(
            {
                "host_repository": "AUTO-MAS-Project/AUTO-MAS",
                "host_commit": host_sha,
                "mode": "report",
                "enforcement": "enforce-new",
                "release_mode": False,
                "official_organizations": ["auto-mas"],
                "official_packages": [],
                "allow_artifacts": [],
            }
        ),
        encoding="utf-8",
    )

    def fake_urlopen(request, *, timeout):
        url = request.full_url
        headers = Message()
        if url == "https://pypi.org/simple/":
            headers["Content-Type"] = "application/vnd.pypi.simple.v1+json"
            return addinfourl(BytesIO(b'{"projects": []}'), headers, url, 200)
        if url.startswith("https://pypi.org/pypi/"):
            headers["Content-Type"] = "application/json"
            return addinfourl(BytesIO(json.dumps(pkg_payload).encode("utf-8")), headers, url, 200)
        if url.startswith("https://files.pythonhosted.org/packages/"):
            headers["Content-Type"] = "application/octet-stream"
            return addinfourl(BytesIO(wheel_bytes), headers, url, 200)
        raise AssertionError(f"unexpected URL: {url}")

    class _FakeOpener:
        def open(self, request, *, timeout):
            return fake_urlopen(request, timeout=timeout)

    monkeypatch.setattr(http_mod, "urlopen", fake_urlopen)
    monkeypatch.setattr(http_mod, "build_opener", lambda *_: _FakeOpener())
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "plugin-index",
            "--packages",
            "packages.json",
            "--blacklist",
            "blacklist.json",
            "--compliance-config",
            "compliance.json",
            "--host-repo",
            "rel-host",
            "--host-python",
            str(rel_python),
            "--output",
            "out/plugins.json",
            "--report",
            "out/report.json",
            "--compliance-output",
            "out/evidence.json",
        ],
    )

    assert main() == 0
    assert targets_log.read_text(encoding="utf-8").splitlines() == ["win_amd64", "linux_x86_64"]
    catalog_doc = json.loads((tmp_path / "out/plugins.json").read_text(encoding="utf-8"))
    report_doc = json.loads((tmp_path / "out/report.json").read_text(encoding="utf-8"))
    evidence_doc = json.loads((tmp_path / "out/evidence.json").read_text(encoding="utf-8"))
    assert len(catalog_doc["plugins"]) == 1
    assert report_doc["compliance"]["status"] == "completed"
    assert report_doc["compliance"]["passed"] == 1
    assert evidence_doc["status"] == "completed"
    assert evidence_doc["host_commit"] == host_sha
    assert evidence_doc["host_git_verified"] is True
    assert evidence_doc["packages"]["auto-mas-demo"]["status"] == "pass"
    assert evidence_doc["packages"]["auto-mas-demo"]["checked_targets"] == [
        "win_amd64",
        "linux_x86_64",
    ]
    assert evidence_doc["packages"]["auto-mas-demo"]["wheels"][0]["sha256"] == wheel_sha


@pytest.mark.parametrize(
    ("mode", "pass_cli_mode", "extra_args"),
    [
        ("report", True, ["--compliance-prepare-error", "failed to checkout fixed host commit"]),
        ("report", True, ["--host-repo", "missing-host"]),
        ("report", False, []),
        (
            "enforce",
            True,
            ["--compliance-prepare-error", "failed to sync host compliance environment"],
        ),
        ("enforce", True, ["--host-repo", "missing-host"]),
        ("enforce", False, []),
    ],
)
def test_cli_host_prepare_failure_report_continues_and_enforce_blocks(
    project, tmp_path: Path, monkeypatch, mode: str, pass_cli_mode: bool, extra_args: list[str]
) -> None:
    """宿主准备失败时：无论模式来自配置还是参数，report 记 not_run 并刷新目录，enforce 阻断发布。"""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "packages.json").write_text('["auto-mas-demo"]', encoding="utf-8")
    (tmp_path / "blacklist.json").write_text(
        '{"packages": [], "pypi_users": [], "pypi_organizations": []}', encoding="utf-8"
    )
    (tmp_path / "compliance.json").write_text(
        json.dumps(
            {
                "host_repository": "AUTO-MAS-Project/AUTO-MAS",
                "host_commit": HOST_SHA,
                "mode": mode,
                "enforcement": "enforce-new",
                "release_mode": False,
                "official_organizations": ["auto-mas"],
                "official_packages": [],
                "allow_artifacts": [],
            }
        ),
        encoding="utf-8",
    )

    pkg_payload = deepcopy(project)

    def fake_urlopen(request, *, timeout):
        url = request.full_url
        headers = Message()
        if url == "https://pypi.org/simple/":
            headers["Content-Type"] = "application/vnd.pypi.simple.v1+json"
            return addinfourl(BytesIO(b'{"projects": []}'), headers, url, 200)
        if url.startswith("https://pypi.org/pypi/"):
            headers["Content-Type"] = "application/json"
            return addinfourl(BytesIO(json.dumps(pkg_payload).encode("utf-8")), headers, url, 200)
        raise AssertionError(f"unexpected URL: {url}")

    monkeypatch.setattr(http_mod, "urlopen", fake_urlopen)
    cli_args = [
        "plugin-index",
        "--packages",
        "packages.json",
        "--blacklist",
        "blacklist.json",
        "--compliance-config",
        "compliance.json",
        *(["--compliance-mode", mode] if pass_cli_mode else []),
        *extra_args,
        "--output",
        "out/plugins.json",
        "--report",
        "out/report.json",
        "--compliance-output",
        "out/evidence.json",
    ]
    monkeypatch.setattr(sys, "argv", cli_args)

    rc = main()
    report_doc = json.loads((tmp_path / "out/report.json").read_text(encoding="utf-8"))
    if mode == "report":
        assert rc == 0
        catalog_doc = json.loads((tmp_path / "out/plugins.json").read_text(encoding="utf-8"))
        evidence_doc = json.loads((tmp_path / "out/evidence.json").read_text(encoding="utf-8"))
        assert len(catalog_doc["plugins"]) == 1
        assert report_doc["compliance"]["status"] == "not_run"
        assert report_doc["compliance"]["passed"] == 0
        assert report_doc["compliance"]["reason"]
        assert evidence_doc["status"] == "not_run"
        assert evidence_doc["summary"]["passed"] == 0
        assert evidence_doc["packages"] == {}
    else:
        assert rc == 1
        assert report_doc["changed"] is False
        assert "preparation failed" in report_doc["error"]
        assert not (tmp_path / "out/plugins.json").exists()
        assert not (tmp_path / "out/evidence.json").exists()


def test_collect_report_and_enforce_modes(catalog, project) -> None:
    def failing_evaluator(_payload, entry) -> PackageComplianceResult:
        return PackageComplianceResult(
            package_name=entry["package_name"],
            plugin_name=entry["plugin_name"],
            version=entry["version"],
            candidate_origin="community",
            status="fail",
            blocked=True,
            tool_error=False,
            wheels=({"filename": "auto_mas_demo-1.0.0-py3-none-any.whl", "sha256": SAMPLE_SHA},),
            allowlisted_artifacts=(),
            blocking_rules=("BASE-S14",),
            findings_count=1,
            findings=({"rule": "BASE-S14", "severity": "BLOCKER", "error": "native binary"},),
        )

    # report 模式保留目录项，但写入完整证据和失败统计
    evidence: dict = {}
    doc_report, report = collect(
        previous=catalog,
        packages=[],
        get=lambda _: deepcopy(project),
        compliance_policy=_policy("report"),
        compliance_evaluator=failing_evaluator,
        evidence_out=evidence,
    )
    assert len(doc_report["plugins"]) == 1
    assert report["compliance"]["failed"] == 1
    assert report["compliance_rejected"] == []
    assert "compliance_preview_only" not in report
    assert evidence["packages"]["auto-mas-demo"]["blocking_rules"] == ["BASE-S14"]

    # enforce 模式拒收不合规包，从目录移除并记录 compliance_rejected
    prior_with_icon = deepcopy(catalog)
    prior_with_icon["plugins"][0]["icon_png"] = (
        "/api/v1/files/auto-mas/plugin-icons/demo/cover?version_no=1"
    )
    from plugin_index.protocol import build_catalog

    prior_with_icon = build_catalog(prior_with_icon["plugins"])
    evidence_enforced: dict = {}
    doc_enforced, report_enforced = collect(
        previous=prior_with_icon,
        packages=[],
        get=lambda _: deepcopy(project),
        compliance_policy=_policy("enforce"),
        compliance_evaluator=failing_evaluator,
        evidence_out=evidence_enforced,
    )
    assert doc_enforced["plugins"] == []
    assert report_enforced["compliance_rejected"] == ["auto-mas-demo"]
    assert report_enforced["compliance_preview_only"] is True
    assert report_enforced["removed_plugin_icons"][0]["removed_plugins"] == [
        {"package_name": "auto-mas-demo", "reason": "compliance_rejected"}
    ]

    # enforce 模式下若已知包遭遇 tool_error，必须 fail-closed 保留上一版目录
    def error_evaluator(_payload, entry) -> PackageComplianceResult:
        return PackageComplianceResult(
            package_name=entry["package_name"],
            plugin_name=entry["plugin_name"],
            version=entry["version"],
            candidate_origin="community",
            status="error",
            blocked=True,
            tool_error=True,
            wheels=(),
            allowlisted_artifacts=(),
            blocking_rules=(),
            findings_count=0,
            findings=(),
            error="transient network error",
        )

    with pytest.raises(ValueError, match="catalog incomplete"):
        collect(
            previous=catalog,
            packages=[],
            get=lambda _: deepcopy(project),
            compliance_policy=_policy("enforce"),
            compliance_evaluator=error_evaluator,
        )


def test_enforce_mode_is_preview_only_in_cli_and_workflow(tmp_path: Path, monkeypatch) -> None:
    """enforce 模式当前仅限预览：CLI 禁止 --publish-icons，工作流禁止非 preview 发布。"""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "packages.json").write_text("[]", encoding="utf-8")
    (tmp_path / "blacklist.json").write_text(
        '{"packages": [], "pypi_users": [], "pypi_organizations": []}', encoding="utf-8"
    )
    (tmp_path / "compliance.json").write_text(
        json.dumps(
            {
                "host_repository": "AUTO-MAS-Project/AUTO-MAS",
                "host_commit": HOST_SHA,
                "mode": "enforce",
                "enforcement": "enforce-new",
                "release_mode": False,
                "official_organizations": ["auto-mas"],
                "official_packages": [],
                "allow_artifacts": [],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "plugin-index",
            "--public-url",
            "https://data.auto-mas.top/api/v1/files/auto-mas/Client/plugins/download",
            "--packages",
            "packages.json",
            "--blacklist",
            "blacklist.json",
            "--compliance-config",
            "compliance.json",
            "--publish-icons",
            "--output",
            "out/plugins.json",
            "--report",
            "out/report.json",
        ],
    )
    assert main() == 1
    report_doc = json.loads((tmp_path / "out/report.json").read_text(encoding="utf-8"))
    assert report_doc["changed"] is False
    assert "preview-only" in report_doc["error"]
    assert not (tmp_path / "out/plugins.json").exists()

    workflow_text = (Path(__file__).parents[1] / ".github" / "workflows" / "update.yml").read_text(
        encoding="utf-8"
    )
    assert 'if mode == "enforce" and operation != "preview":' in workflow_text
    assert "steps.compliance.outputs.mode != 'enforce'" in workflow_text
    assert ".compliance_preview_only == true" in workflow_text


def test_publisher_allows_report_catalog_and_blocks_enforce_preview_and_unverified(
    project, tmp_path: Path, monkeypatch
) -> None:
    """共同发布器门禁：观察目录可到达上传端；强制预览、缺报告或摘要不匹配均不得触发上传。"""
    from plugin_index import publish as publish_mod
    from plugin_index.protocol import build_catalog

    monkeypatch.chdir(tmp_path)
    host_dir = Path("rel-host")
    pkg_payload = deepcopy(project)
    pkg_version = pkg_payload["info"]["version"]
    host_sha = _init_fake_host_repo(
        host_dir,
        "import hashlib, json, subprocess, sys\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "wheel = Path(args[0])\n"
        "origin = args[args.index('--candidate-origin') + 1]\n"
        "enforcement = args[args.index('--enforcement') + 1]\n"
        "sha = hashlib.sha256(wheel.read_bytes()).hexdigest()\n"
        "commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()\n"
        "print(json.dumps({'host_commit': commit, 'host_core_version': '5.10.0b2', "
        "'candidate_origin': origin, 'enforcement_mode': enforcement, "
        "'tool_error': False, 'blocked': True, "
        "'stage_status': {'static': 'FAIL', 'runtime': 'NOT_RUN'}, "
        "'rule_coverage': {'BASE-S01': 'PASS', 'BASE-S14': 'FAIL'}, "
        f"'provenance': [{{'path': wheel.as_posix(), 'wheel_sha256': sha, "
        "'plugin_id': 'demo_adapter', 'package_name': 'auto-mas-demo', "
        f"'version': {pkg_version!r}}}], "
        "'findings': [{'rule': 'BASE-S14', 'severity': 'BLOCKER', 'error': 'native'}]}))\n"
        "raise SystemExit(1)\n",
    )

    wheel_bytes = _zip_wheel_bytes("demo")
    wheel_sha = hashlib.sha256(wheel_bytes).hexdigest()
    pkg_payload["urls"] = [
        {
            "packagetype": "bdist_wheel",
            "filename": f"auto_mas_demo-{pkg_version}-py3-none-any.whl",
            "url": (
                "https://files.pythonhosted.org/packages/x/"
                f"auto_mas_demo-{pkg_version}-py3-none-any.whl"
            ),
            "digests": {"sha256": wheel_sha},
            "yanked": False,
        }
    ]
    (tmp_path / "packages.json").write_text('["auto-mas-demo"]', encoding="utf-8")
    (tmp_path / "blacklist.json").write_text(
        '{"packages": [], "pypi_users": [], "pypi_organizations": []}', encoding="utf-8"
    )
    (tmp_path / "compliance.json").write_text(
        json.dumps(
            {
                "host_repository": "AUTO-MAS-Project/AUTO-MAS",
                "host_commit": host_sha,
                "mode": "report",
                "enforcement": "enforce-new",
                "release_mode": False,
                "official_organizations": ["auto-mas"],
                "official_packages": [],
                "allow_artifacts": [],
            }
        ),
        encoding="utf-8",
    )

    def fake_urlopen(request, *, timeout):
        url = request.full_url
        headers = Message()
        if url == "https://pypi.org/simple/":
            headers["Content-Type"] = "application/vnd.pypi.simple.v1+json"
            return addinfourl(BytesIO(b'{"projects": []}'), headers, url, 200)
        if url.startswith("https://pypi.org/pypi/"):
            headers["Content-Type"] = "application/json"
            return addinfourl(BytesIO(json.dumps(pkg_payload).encode("utf-8")), headers, url, 200)
        if url.startswith("https://files.pythonhosted.org/packages/"):
            headers["Content-Type"] = "application/octet-stream"
            return addinfourl(BytesIO(wheel_bytes), headers, url, 200)
        raise AssertionError(f"unexpected URL: {url}")

    class _FakeOpener:
        def open(self, request, *, timeout):
            return fake_urlopen(request, timeout=timeout)

    monkeypatch.setattr(http_mod, "urlopen", fake_urlopen)
    monkeypatch.setattr(http_mod, "build_opener", lambda *_: _FakeOpener())

    public_url = "https://data.auto-mas.top/api/v1/files/auto-mas/Client/plugins/download"
    live_doc = [build_catalog([])]
    get_calls: list[str] = []
    uploads: list[bytes] = []

    def fake_get(url, **_kw):
        get_calls.append(url)
        return live_doc[0]

    def fake_upload(_url, _token, content, _note):
        uploads.append(content)
        live_doc[0] = json.loads(content.decode("utf-8"))
        return {
            "code": 0,
            "data": {
                "id": 7,
                "project_key": "auto-mas",
                "category_key": "Client",
                "file_key": "plugins",
                "published_version_no": 2,
                "version": {"version_no": 2, "review_status": "approved"},
            },
        }

    monkeypatch.setattr(publish_mod, "get_json", fake_get)
    monkeypatch.setattr(publish_mod, "_upload", fake_upload)
    monkeypatch.setenv("AUTOMAS_TOKEN", "test-token")

    def run_collect(mode: str, prefix: str) -> None:
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "plugin-index",
                "--packages",
                "packages.json",
                "--blacklist",
                "blacklist.json",
                "--compliance-config",
                "compliance.json",
                "--compliance-mode",
                mode,
                "--host-repo",
                "rel-host",
                "--host-python",
                sys.executable,
                "--output",
                f"{prefix}/plugins.json",
                "--report",
                f"{prefix}/report.json",
                "--compliance-output",
                f"{prefix}/evidence.json",
            ],
        )
        assert main() == 0

    def run_publish(source: str, report: str) -> int:
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "plugin-index-publish",
                "--source",
                source,
                "--report",
                report,
                "--file-id",
                "7",
                "--public-url",
                public_url,
            ],
        )
        return publish_mod.main()

    # 1. report 观察目录可正常通过共同发布器到达替身上传端
    run_collect("report", "report-out")
    assert run_publish("report-out/plugins.json", "report-out/report.json") == 0
    assert len(uploads) == 1
    gets_after_report = len(get_calls)

    # 2. enforce 预览目录被共同发布器拦截，绝不触达数据站查询与上传端
    run_collect("enforce", "enforce-out")
    assert run_publish("enforce-out/plugins.json", "enforce-out/report.json") == 1
    assert len(get_calls) == gets_after_report
    assert len(uploads) == 1

    # 3. 缺少采集报告证明时拒绝发布，不发数据站查询
    assert run_publish("report-out/plugins.json", "missing-report.json") == 1
    assert len(get_calls) == gets_after_report
    assert len(uploads) == 1

    # 4. 报告摘要与待发目录不匹配（试图拿 report 报告冒充发布 enforce 预览目录）时拒绝发布
    assert run_publish("enforce-out/plugins.json", "report-out/report.json") == 1
    assert len(get_calls) == gets_after_report
    assert len(uploads) == 1

    # 5. 报告文件内容为 JSON null 时同样拒绝发布，连数据站查询都不会发出
    (tmp_path / "null-report.json").write_text("null", encoding="utf-8")
    assert run_publish("enforce-out/plugins.json", "null-report.json") == 1
    assert len(get_calls) == gets_after_report
    assert len(uploads) == 1
    with pytest.raises(publish_mod.PublishError, match="JSON object"):
        publish_mod.publish(
            (tmp_path / "enforce-out/plugins.json").read_bytes(),
            file_id=7,
            public_url=public_url,
            token="test-token",
            report=None,
        )
    assert len(get_calls) == gets_after_report
    assert len(uploads) == 1


def test_policy_rejects_enforce_shadow_duplicate_allow_and_unifies_org_default() -> None:
    """enforce 禁配 shadow，禁止重复白名单摘要，缺省官方组织与 dataclass 默认一致。"""
    default_policy = CompliancePolicy.from_config(
        {"host_repository": "AUTO-MAS-Project/AUTO-MAS", "host_commit": HOST_SHA}
    )
    assert default_policy.official_organizations == frozenset({"auto-mas"})

    explicit_empty = CompliancePolicy.from_config(
        {
            "host_repository": "AUTO-MAS-Project/AUTO-MAS",
            "host_commit": HOST_SHA,
            "official_organizations": [],
        }
    )
    assert explicit_empty.official_organizations == frozenset()

    with pytest.raises(ValueError, match="cannot use enforcement 'shadow'"):
        _policy(mode="enforce", enforcement="shadow")

    shadow_report = _policy(mode="report", enforcement="shadow")
    with pytest.raises(ValueError, match="cannot use enforcement 'shadow'"):
        shadow_report.with_mode("enforce")

    with pytest.raises(ValueError, match="duplicate allow_artifacts"):
        _policy(
            allow_artifacts=[
                {"sha256": SAMPLE_SHA, "reason": "first"},
                {"sha256": SAMPLE_SHA.upper(), "reason": "second"},
            ]
        )


def test_select_target_wheels_strict_validation() -> None:
    """异常 urls、非法文件名/yanked、URL 末段不符及同名异 SHA 均须报 ValueError（tool_error）。"""
    entry = {"package_name": "auto-mas-demo", "plugin_name": "demo", "version": "1.0.0"}

    with pytest.raises(ValueError, match="missing urls list"):
        select_target_wheels({}, entry)
    with pytest.raises(ValueError, match="missing urls list"):
        select_target_wheels({"urls": None}, entry)

    def _wheel_item(**overrides):
        base = {
            "packagetype": "bdist_wheel",
            "filename": "auto_mas_demo-1.0.0-py3-none-any.whl",
            "url": "https://files.pythonhosted.org/packages/x/auto_mas_demo-1.0.0-py3-none-any.whl",
            "digests": {"sha256": SAMPLE_SHA},
            "yanked": False,
        }
        base.update(overrides)
        return base

    # 精确重复幂等去重
    specs = select_target_wheels({"urls": [_wheel_item(), _wheel_item()]}, entry)
    assert len(specs) == 1

    # 同名不同 SHA 必须报错而非静默跳过
    with pytest.raises(ValueError, match="conflicting duplicate wheel"):
        select_target_wheels(
            {"urls": [_wheel_item(), _wheel_item(digests={"sha256": SAMPLE_SHA_2})]},
            entry,
        )

    # 非 bool / 缺失 yanked、.whl 错 packagetype、路径穿越文件名、URL 末段不符与版本不匹配均报错
    with pytest.raises(ValueError, match="yanked"):
        select_target_wheels({"urls": [_wheel_item(yanked="false")]}, entry)
    with pytest.raises(ValueError, match="yanked"):
        select_target_wheels({"urls": [_wheel_item(yanked=None)]}, entry)
    no_yanked = _wheel_item()
    del no_yanked["yanked"]
    with pytest.raises(ValueError, match="yanked"):
        select_target_wheels({"urls": [no_yanked]}, entry)
    with pytest.raises(ValueError, match="packagetype"):
        select_target_wheels({"urls": [_wheel_item(packagetype="sdist")]}, entry)
    with pytest.raises(ValueError, match="invalid wheel filename"):
        select_target_wheels({"urls": [_wheel_item(filename="../evil.whl")]}, entry)
    with pytest.raises(ValueError, match="invalid PyPI wheel URL"):
        select_target_wheels(
            {
                "urls": [
                    _wheel_item(
                        url="https://files.pythonhosted.org/packages/x/other_name-1.0.0-py3-none-any.whl"
                    )
                ]
            },
            entry,
        )
    with pytest.raises(ValueError, match="does not match target"):
        select_target_wheels(
            {
                "urls": [
                    _wheel_item(
                        filename="auto_mas_demo-2.0.0-py3-none-any.whl",
                        url="https://files.pythonhosted.org/packages/x/auto_mas_demo-2.0.0-py3-none-any.whl",
                    )
                ]
            },
            entry,
        )


def test_evaluate_package_strict_schema_shadow_blocker_and_partial_failure(tmp_path: Path) -> None:
    """严格校验宿主报告模型、shadow 下 BLOCKER 绝不判 pass 且部分失败如实记账。"""
    w1 = _zip_wheel_bytes("win")
    w2 = _zip_wheel_bytes("linux")
    sha1 = hashlib.sha256(w1).hexdigest()
    sha2 = hashlib.sha256(w2).hexdigest()
    entry = {"package_name": "auto-mas-demo", "plugin_name": "demo", "version": "1.0.0"}
    single_payload = {
        "urls": [
            {
                "packagetype": "bdist_wheel",
                "filename": "auto_mas_demo-1.0.0-py3-none-win_amd64.whl",
                "url": "https://files.pythonhosted.org/packages/x/auto_mas_demo-1.0.0-py3-none-win_amd64.whl",
                "digests": {"sha256": sha1},
                "yanked": False,
            }
        ]
    }

    # 1. shadow 下有 BLOCKER（宿主 blocked=False）绝不能标 pass
    shadow_res = evaluate_package(
        single_payload,
        entry,
        policy=_policy("report", enforcement="shadow"),
        host_repo=tmp_path,
        fetch=lambda *_, **__: w1,
        runner=lambda **_: _host_report(
            sha256=sha1,
            filename="auto_mas_demo-1.0.0-py3-none-win_amd64.whl",
            plugin_id="demo",
            enforcement_mode="shadow",
            blocked=False,
            static_status="FAIL",
            findings=[
                {
                    "rule": "BASE-S14",
                    "severity": "BLOCKER",
                    "error": "native binary detected",
                    "exempted": False,
                }
            ],
        ),
    )
    assert shadow_res.status == "fail"
    assert shadow_res.blocked is False
    assert shadow_res.blocking_rules == ("BASE-S14",)
    assert shadow_res.wheel_checks[0]["status"] == "fail"
    assert shadow_res.wheel_checks[0]["findings"][0]["rule"] == "BASE-S14"

    # 2. 共享库伪装插件（wheel 仅声明 auto-mas-library，宿主返回 plugin_id=None + PASS）必须拒收
    lib_res = evaluate_package(
        single_payload,
        entry,
        policy=_policy("enforce"),
        host_repo=tmp_path,
        fetch=lambda *_, **__: w1,
        runner=lambda **_: _host_report(
            sha256=sha1,
            filename="auto_mas_demo-1.0.0-py3-none-win_amd64.whl",
            plugin_id=None,
            blocked=False,
            static_status="PASS",
        ),
    )
    assert lib_res.status == "fail"
    assert lib_res.blocked is True
    assert lib_res.tool_error is False
    assert lib_res.blocking_rules == ("BASE-S01",)
    assert lib_res.findings[0]["category"] == "WHEEL_PLUGIN_IDENTITY_MISMATCH"

    # 3. 缺关键字段、字符串 exempted、缺 rule_coverage、多条 provenance、矛盾报告均入 tool_error
    bad_reports = [
        {"host_commit": HOST_SHA, "provenance": [{"wheel_sha256": sha1}]},
        {
            **_host_report(sha256=sha1, filename="auto_mas_demo-1.0.0-py3-none-win_amd64.whl"),
            "provenance": [{"wheel_sha256": sha1}, {"wheel_sha256": sha1}],
        },
        _host_report(
            sha256=sha1,
            filename="auto_mas_demo-1.0.0-py3-none-win_amd64.whl",
            blocked=False,
            static_status="PASS",
            findings=[
                {
                    "rule": "BASE-S14",
                    "severity": "BLOCKER",
                    "error": "fake string exempted",
                    "exempted": "false",
                }
            ],
        ),
        _host_report(
            sha256=sha1,
            filename="auto_mas_demo-1.0.0-py3-none-win_amd64.whl",
            rule_coverage={"BASE-S01": "PASS"},
        ),
        _host_report(
            sha256=sha1,
            filename="auto_mas_demo-1.0.0-py3-none-win_amd64.whl",
            blocked=False,
            static_status="FAIL",
            findings=[{"rule": "BASE-S14", "severity": "BLOCKER", "error": "contradiction"}],
        ),
    ]
    for bad in bad_reports:
        res = evaluate_package(
            single_payload,
            entry,
            policy=_policy("enforce"),
            host_repo=tmp_path,
            fetch=lambda *_, **__: w1,
            runner=lambda *_a, _b=bad, **_kw: _b,
        )
        assert res.status == "error"
        assert res.tool_error is True

    # 4. 超出预算 deadline 时优雅返回 error，不阻塞整轮采集
    budget_res = evaluate_package(
        single_payload,
        entry,
        policy=_policy("report"),
        host_repo=tmp_path,
        fetch=lambda *_, **__: pytest.fail("should stop before downloading when budget expired"),
        deadline=0.0,
    )
    assert budget_res.status == "error"
    assert "budget exceeded" in (budget_res.error or "")

    # 3. 双轮包第 2 轮失败时，checked 标志与 wheel_checks 如实反映第 1 轮完成、第 2 轮出错
    two_payload = {
        "urls": [
            {
                "packagetype": "bdist_wheel",
                "filename": "auto_mas_demo-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
                "url": "https://files.pythonhosted.org/packages/x/auto_mas_demo-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
                "digests": {"sha256": sha2},
                "yanked": False,
            },
            {
                "packagetype": "bdist_wheel",
                "filename": "auto_mas_demo-1.0.0-py3-none-win_amd64.whl",
                "url": "https://files.pythonhosted.org/packages/x/auto_mas_demo-1.0.0-py3-none-win_amd64.whl",
                "digests": {"sha256": sha1},
                "yanked": False,
            },
        ]
    }

    def partial_runner(**kw) -> dict:
        wheel = kw["wheels"][0]
        if "win_amd64" in wheel.filename:
            raise ValueError("simulated runner crash on second wheel")
        return _host_report(sha256=wheel.sha256, filename=wheel.filename, plugin_id="demo")

    partial_res = evaluate_package(
        two_payload,
        entry,
        policy=_policy("report"),
        host_repo=tmp_path,
        fetch=lambda url, **_: w1 if "win_amd64" in url else w2,
        runner=partial_runner,
    )
    assert partial_res.status == "error"
    assert partial_res.checked_targets == ("linux_x86_64",)
    by_name = {item["filename"]: item for item in partial_res.wheels}
    assert by_name["auto_mas_demo-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl"]["checked"] is True
    assert by_name["auto_mas_demo-1.0.0-py3-none-win_amd64.whl"]["checked"] is False
    assert [c["status"] for c in partial_res.wheel_checks] == ["pass", "error"]


def test_run_host_compliance_check_rejects_rc_blocked_contradiction(tmp_path: Path) -> None:
    """子进程返回码与报告 blocked 布尔矛盾时，直接拒绝而非放行。"""
    from plugin_index.compliance import VerifiedWheel, run_host_compliance_check

    host_dir = tmp_path / "host"
    script = host_dir / "scripts" / "plugin_compliance_check.py"
    script.parent.mkdir(parents=True)
    wheel_path = tmp_path / "demo-1.0.0-py3-none-any.whl"
    wheel_path.write_bytes(b"wheel")
    sha = hashlib.sha256(b"wheel").hexdigest()
    script.write_text(
        "import json\n"
        f"print(json.dumps({{'host_commit': '{HOST_SHA}', 'tool_error': False, 'blocked': True, "
        f"'stage_status': {{'static': 'FAIL'}}, 'provenance': [{{'wheel_sha256': '{sha}'}}], "
        "'findings': []}))\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="contradicts blocked"):
        run_host_compliance_check(
            host_repo=host_dir,
            host_python=Path(sys.executable),
            wheels=[VerifiedWheel(filename=wheel_path.name, sha256=sha, path=wheel_path)],
            candidate_origin="community",
            policy=_policy("enforce"),
            allowlisted=[],
            target_platform="linux_x86_64",
        )


def test_verify_host_repo_catches_wrong_head_and_dirty_tree(tmp_path: Path) -> None:
    """本地含 .git 的宿主目录必须严格匹配固定 HEAD 且工作树干净。"""
    import subprocess

    repo = tmp_path / "host-git"
    script = repo / "scripts" / "plugin_compliance_check.py"
    script.parent.mkdir(parents=True)
    script.write_text("print('ok')\n", encoding="utf-8")
    (repo / ".python-version").write_text("3.12.13\n", encoding="utf-8")
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "ci@example.com"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "CI"],
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"],
        check=True,
        capture_output=True,
    )
    actual_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    assert verify_host_repo(repo, actual_sha) is True
    assert resolve_target_python_version(repo) == "3.12.13"

    # 缺少 .git 目录时 fail-closed
    non_git = tmp_path / "non-git"
    (non_git / "scripts").mkdir(parents=True)
    (non_git / "scripts" / "plugin_compliance_check.py").write_text(
        "print('ok')\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="missing .git"):
        verify_host_repo(non_git, actual_sha)

    with pytest.raises(ValueError, match="HEAD mismatch"):
        verify_host_repo(repo, HOST_SHA)

    script.write_text("print('tampered')\n", encoding="utf-8")
    with pytest.raises(ValueError, match="uncommitted tracked"):
        verify_host_repo(repo, actual_sha)


def test_direct_collect_api_guards_and_report_evaluator_crash_resilience(
    catalog, project, tmp_path: Path, monkeypatch
) -> None:
    """直调 collect() 亦拦 enforce 头像与缺 evaluator；report 缺 evaluator 记 not_run。"""
    icon_calls: list[bytes] = []

    def fake_icon_publisher(png: bytes) -> str:
        icon_calls.append(png)
        return "/api/v1/files/auto-mas/plugin-icons/demo/cover?version_no=1"

    # enforce + icon_publisher 入口即拒，零调用
    with pytest.raises(ValueError, match="cannot publish icons"):
        collect(
            previous=catalog,
            packages=[],
            get=lambda _: deepcopy(project),
            icon_loader=lambda *_: b"png",
            icon_publisher=fake_icon_publisher,
            compliance_policy=_policy("enforce"),
            compliance_evaluator=lambda *_: pytest.fail("should fail before running"),
        )
    assert icon_calls == []

    # enforce + evaluator=None 入口即拒，绝不宣称 completed
    with pytest.raises(ValueError, match="evaluator is required"):
        collect(
            previous=catalog,
            packages=[],
            get=lambda _: deepcopy(project),
            compliance_policy=_policy("enforce"),
            compliance_evaluator=None,
        )

    # report + evaluator=None 明确写 not_run，绝不写 completed
    evidence_not_run: dict = {}
    _, report_not_run = collect(
        previous=catalog,
        packages=[],
        get=lambda _: deepcopy(project),
        compliance_policy=_policy("report"),
        compliance_evaluator=None,
        evidence_out=evidence_not_run,
    )
    assert report_not_run["publishable"] is True
    assert report_not_run["compliance_mode"] == "report"
    assert report_not_run["compliance"]["status"] == "not_run"
    assert evidence_not_run["status"] == "not_run"
    assert evidence_not_run["summary"]["passed"] == 0
    assert evidence_not_run["target_python_version"] == TARGET_PYTHON_VERSION

    # report 模式下 evaluator 抛出意外异常，不得把已知元数据刷坏
    evidence_crash: dict = {}
    doc_crash, report_crash = collect(
        previous=catalog,
        packages=[],
        get=lambda _: deepcopy(project),
        compliance_policy=_policy("report"),
        compliance_evaluator=lambda *_: (_ for _ in ()).throw(TypeError("boom")),
        evidence_out=evidence_crash,
    )
    assert len(doc_crash["plugins"]) == 1
    assert report_crash["publishable"] is True
    assert report_crash["compliance"]["errors"] == 1
    assert evidence_crash["packages"]["auto-mas-demo"]["status"] == "error"

    # off 模式 CLI 仅清理真实旧合规证据；保护无关用户文件，并拒绝输出路径冲突
    monkeypatch.chdir(tmp_path)
    (tmp_path / "packages.json").write_text("[]", encoding="utf-8")
    (tmp_path / "blacklist.json").write_text(
        '{"packages": [], "pypi_users": [], "pypi_organizations": []}', encoding="utf-8"
    )
    stale = tmp_path / "out/evidence.json"
    stale.parent.mkdir(parents=True)
    stale.write_text(
        json.dumps({"schema_version": 1, "host_commit": HOST_SHA, "packages": {}}),
        encoding="utf-8",
    )

    def fake_simple(request, *, timeout):
        headers = Message()
        headers["Content-Type"] = "application/vnd.pypi.simple.v1+json"
        return addinfourl(BytesIO(b'{"projects": []}'), headers, request.full_url, 200)

    monkeypatch.setattr(http_mod, "urlopen", fake_simple)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "plugin-index",
            "--packages",
            "packages.json",
            "--blacklist",
            "blacklist.json",
            "--compliance-mode",
            "off",
            "--output",
            "out/plugins.json",
            "--report",
            "out/report.json",
            "--compliance-output",
            "out/evidence.json",
        ],
    )
    assert main() == 0
    assert not stale.exists()

    # 路径冲突（--output 与 --compliance-output 指向同一文件）必须在写盘前拒绝，不得删掉目录
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "plugin-index",
            "--packages",
            "packages.json",
            "--blacklist",
            "blacklist.json",
            "--compliance-mode",
            "off",
            "--output",
            "out/plugins.json",
            "--report",
            "out/report.json",
            "--compliance-output",
            "out/plugins.json",
        ],
    )
    assert main() == 1
    assert (tmp_path / "out/plugins.json").is_file()

    # 常规 preview 模式（即使 report/off）亦标 preview_only=True、publishable=False 且禁发布头像
    with pytest.raises(ValueError, match="preview mode cannot publish icons"):
        collect(
            previous=catalog,
            packages=[],
            preview=True,
            get=lambda _: deepcopy(project),
            icon_loader=lambda *_: b"png",
            icon_publisher=fake_icon_publisher,
        )
    _, preview_report = collect(
        previous=catalog,
        packages=[],
        preview=True,
        get=lambda _: deepcopy(project),
        compliance_policy=_policy("report"),
        compliance_evaluator=None,
    )
    assert preview_report["preview_only"] is True
    assert preview_report["publishable"] is False

    # 注入的 evaluator 返回错误包名或矛盾状态（pass + tool_error=True）必须被拦截
    bad_eval_res = PackageComplianceResult(
        package_name="wrong-package",
        plugin_name="demo_adapter",
        version=project["info"]["version"],
        candidate_origin="community",
        status="pass",
        blocked=False,
        tool_error=False,
        wheels=(),
        allowlisted_artifacts=(),
        blocking_rules=(),
        findings_count=0,
        findings=(),
    )
    with pytest.raises(ValueError, match="catalog incomplete"):
        collect(
            previous=catalog,
            packages=[],
            get=lambda _: deepcopy(project),
            compliance_policy=_policy("enforce"),
            compliance_evaluator=lambda *_: bad_eval_res,
        )


def test_direct_publish_api_strict_report_gates(catalog, tmp_path: Path, monkeypatch) -> None:
    """共同 publish() 强校报告类型、重复键与重建摘要绑定，并放行合法 off 与 report/not_run。"""
    from plugin_index import publish as publish_mod
    from plugin_index.protocol import canonical_bytes

    public_url = "https://data.auto-mas.top/api/v1/files/auto-mas/Client/plugins/download"
    payload = canonical_bytes(catalog)
    rev = catalog["revision"]
    get_calls: list[str] = []
    uploads: list[bytes] = []

    def fail_get(url, **_):
        get_calls.append(url)
        pytest.fail("must reject invalid report before querying data center")

    def fail_upload(*_):
        uploads.append(b"x")
        pytest.fail("must reject invalid report before uploading")

    # 1. 省略 report / 最小字段 / 错类型 / enforce / 缺失或冲突 source_revision 均拒绝且零调用
    bad_reports: list[tuple[object, str | None]] = [
        (None, None),
        ({"catalog_revision": rev}, None),
        (
            {"changed": True, "publishable": 1, "compliance_mode": "off", "catalog_revision": rev},
            None,
        ),
        (
            {
                "changed": True,
                "publishable": True,
                "compliance_mode": "off",
                "compliance_preview_only": 1,
                "catalog_revision": rev,
            },
            None,
        ),
        (
            {
                "changed": True,
                "publishable": True,
                "compliance_mode": "off",
                "requires_rebuild": "true",
                "catalog_revision": rev,
            },
            None,
        ),
        (
            {
                "changed": True,
                "publishable": True,
                "compliance_mode": "report",
                "compliance": [],
                "catalog_revision": rev,
            },
            None,
        ),
        (
            {
                "changed": True,
                "publishable": True,
                "compliance_mode": "enforce",
                "compliance": {"mode": "enforce", "status": "completed"},
                "catalog_revision": rev,
            },
            None,
        ),
        (
            {
                "changed": True,
                "publishable": True,
                "preview_only": True,
                "compliance_mode": "off",
                "catalog_revision": rev,
            },
            None,
        ),
        (
            {
                "changed": True,
                "publishable": True,
                "compliance_mode": ["off"],
                "catalog_revision": rev,
            },
            None,
        ),
        (
            {
                "changed": True,
                "publishable": True,
                "compliance_mode": "off",
                "catalog_revision": rev,
                "source_revision": "abc123",
            },
            "abc123",
        ),
        (
            {
                "changed": True,
                "publishable": True,
                "compliance_mode": "off",
                "catalog_revision": rev,
                "source_revision": SAMPLE_SHA,
            },
            None,
        ),
        (
            {
                "changed": True,
                "publishable": True,
                "compliance_mode": "off",
                "catalog_revision": rev,
                "source_revision": SAMPLE_SHA,
            },
            SAMPLE_SHA_2,
        ),
    ]
    # 省略 report 关键字参数本身
    with pytest.raises(publish_mod.PublishError, match="JSON object"):
        publish_mod.publish(
            payload,
            file_id=7,
            public_url=public_url,
            token="test-token",
            get=fail_get,
            upload=fail_upload,
        )
    for bad_report, replace_rev in bad_reports:
        with pytest.raises(publish_mod.PublishError):
            publish_mod.publish(
                payload,
                file_id=7,
                public_url=public_url,
                token="test-token",
                report=bad_report,
                replace_revision=replace_rev,
                get=fail_get,
                upload=fail_upload,
            )
    assert get_calls == []
    assert uploads == []

    # 2. CLI 拒绝含重复键的 JSON 报告（防后写覆盖）
    monkeypatch.chdir(tmp_path)
    (tmp_path / "plugins.json").write_bytes(payload)
    (tmp_path / "dup-report.json").write_text(
        '{"changed": true, "publishable": false, "publishable": true, '
        f'"compliance_mode": "off", "catalog_revision": "{rev}"}}',
        encoding="utf-8",
    )
    monkeypatch.setenv("AUTOMAS_TOKEN", "test-token")
    monkeypatch.setattr(publish_mod, "get_json", fail_get)
    monkeypatch.setattr(publish_mod, "_upload", fail_upload)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "plugin-index-publish",
            "--source",
            "plugins.json",
            "--report",
            "dup-report.json",
            "--file-id",
            "7",
            "--public-url",
            public_url,
        ],
    )
    assert publish_mod.main() == 1
    assert get_calls == []

    # 3. 正向保留：真实 off 与 report/not_run 报告可通过发布门禁
    for ok_report in (
        {
            "changed": True,
            "publishable": True,
            "compliance_mode": "off",
            "catalog_revision": rev,
        },
        {
            "changed": True,
            "publishable": True,
            "compliance_mode": "report",
            "compliance": {"mode": "report", "status": "not_run", "reason": "host unavailable"},
            "catalog_revision": rev,
        },
    ):
        res = publish_mod.publish(
            payload,
            file_id=7,
            public_url=public_url,
            token="test-token",
            report=ok_report,
            get=lambda *_, **__: catalog,
            upload=fail_upload,
        )
        assert res["state"] == "unchanged"


def test_strict_json_rejects_nan_and_report_mode_degrades_on_git_timeout(
    project, tmp_path: Path, monkeypatch
) -> None:
    """strict JSON 拒绝 NaN/Infinity；verify_host_repo 遇 git 超时时 report 正常降级 not_run。"""
    with pytest.raises(ValueError, match="disallowed JSON constant"):
        load_json_strict('{"value": NaN}')
    with pytest.raises(ValueError, match="disallowed JSON constant"):
        load_json_strict('{"value": Infinity}')

    from plugin_index import collect as collect_mod

    monkeypatch.chdir(tmp_path)
    (tmp_path / "packages.json").write_text('["auto-mas-demo"]', encoding="utf-8")
    (tmp_path / "blacklist.json").write_text(
        '{"packages": [], "pypi_users": [], "pypi_organizations": []}', encoding="utf-8"
    )
    (tmp_path / "compliance.json").write_text(
        json.dumps(
            {
                "host_repository": "AUTO-MAS-Project/AUTO-MAS",
                "host_commit": HOST_SHA,
                "mode": "report",
                "enforcement": "enforce-new",
                "release_mode": False,
                "official_organizations": ["auto-mas"],
                "official_packages": [],
                "allow_artifacts": [],
            }
        ),
        encoding="utf-8",
    )

    def _timeout_verify(_repo: Path, _commit: str) -> bool:
        raise subprocess.TimeoutExpired(cmd=["git", "rev-parse", "HEAD"], timeout=15)

    pkg_payload = deepcopy(project)

    def fake_urlopen(request, *, timeout):
        url = request.full_url
        headers = Message()
        if url == "https://pypi.org/simple/":
            headers["Content-Type"] = "application/vnd.pypi.simple.v1+json"
            return addinfourl(BytesIO(b'{"projects": []}'), headers, url, 200)
        if url.startswith("https://pypi.org/pypi/"):
            headers["Content-Type"] = "application/json"
            return addinfourl(BytesIO(json.dumps(pkg_payload).encode("utf-8")), headers, url, 200)
        raise AssertionError(f"unexpected URL: {url}")

    monkeypatch.setattr(collect_mod, "verify_host_repo", _timeout_verify)
    monkeypatch.setattr(http_mod, "urlopen", fake_urlopen)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "plugin-index",
            "--packages",
            "packages.json",
            "--blacklist",
            "blacklist.json",
            "--compliance-config",
            "compliance.json",
            "--host-repo",
            "any-host",
            "--output",
            "out/plugins.json",
            "--report",
            "out/report.json",
            "--compliance-output",
            "out/evidence.json",
        ],
    )
    assert main() == 0
    report_doc = json.loads((tmp_path / "out/report.json").read_text(encoding="utf-8"))
    evidence_doc = json.loads((tmp_path / "out/evidence.json").read_text(encoding="utf-8"))
    assert report_doc["publishable"] is True
    assert report_doc["compliance"]["status"] == "not_run"
    assert evidence_doc["status"] == "not_run"


def test_path_collision_preserves_existing_file_and_strips_auto_mas_env_and_empty_pass(
    catalog, project, tmp_path: Path, monkeypatch
) -> None:
    """路径冲突不覆写已有文件；子进程剥离 AUTO_MAS_ENV；无证据 PASS 与超限解压均拒绝。"""
    from plugin_index import compliance as compliance_mod

    # 1. --output == --report 冲突时直接报错退出，绝不覆写原目录内容
    monkeypatch.chdir(tmp_path)
    (tmp_path / "packages.json").write_text("[]", encoding="utf-8")
    (tmp_path / "blacklist.json").write_text(
        '{"packages": [], "pypi_users": [], "pypi_organizations": []}', encoding="utf-8"
    )
    existing = tmp_path / "out/plugins.json"
    existing.parent.mkdir(parents=True)
    sentinel = '{"keep": "original-catalog"}'
    existing.write_text(sentinel, encoding="utf-8")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "plugin-index",
            "--packages",
            "packages.json",
            "--blacklist",
            "blacklist.json",
            "--compliance-mode",
            "off",
            "--output",
            "out/plugins.json",
            "--report",
            "out/plugins.json",
            "--compliance-output",
            "out/evidence.json",
        ],
    )
    assert main() == 1
    assert existing.read_text(encoding="utf-8") == sentinel

    # 2. 父进程设置 AUTO_MAS_ENV=production 时，宿主合规子进程必须剥离该变量
    monkeypatch.setenv("AUTO_MAS_ENV", "production")
    monkeypatch.setenv("AUTO_MAS_DEV_CORE_VERSION", "9.9.9")
    sanitized = compliance_mod._sanitized_subprocess_env()
    assert "AUTO_MAS_ENV" not in sanitized
    assert "AUTO_MAS_DEV_CORE_VERSION" not in sanitized

    # 3. 注入 evaluator 返回同包同版本但 wheels/wheel_checks/checked_targets 全空的 PASS 必须拒绝
    empty_pass = PackageComplianceResult(
        package_name="auto-mas-demo",
        plugin_name="demo_adapter",
        version=project["info"]["version"],
        candidate_origin="community",
        status="pass",
        blocked=False,
        tool_error=False,
        wheels=(),
        allowlisted_artifacts=(),
        blocking_rules=(),
        findings_count=0,
        findings=(),
    )
    with pytest.raises(ValueError, match="catalog incomplete"):
        collect(
            previous=catalog,
            packages=[],
            get=lambda _: deepcopy(project),
            compliance_policy=_policy("enforce"),
            compliance_evaluator=lambda *_: empty_pass,
        )

    # 4. 流式解压字节上限校验生效（防伪造头或高压缩比炸弹）
    big_wheel = tmp_path / "big.whl"
    with zipfile.ZipFile(big_wheel, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("demo/data.bin", b"\x00" * 4096)
    monkeypatch.setattr(compliance_mod, "_MAX_WHEEL_UNCOMPRESSED_BYTES", 1024)
    with pytest.raises(ValueError, match="uncompressed size exceeds limit"):
        compliance_mod._validate_wheel_archive(big_wheel, "big.whl")
