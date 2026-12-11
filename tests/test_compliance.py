"""市场侧合规复跑、SHA-256 绑定与准入策略的回归测试。"""

import hashlib
import json
import os
import sys
import venv
from copy import deepcopy
from email.message import Message
from io import BytesIO
from pathlib import Path
from urllib.response import addinfourl

import pytest

from plugin_index import http as http_mod
from plugin_index.collect import collect, main
from plugin_index.compliance import (
    AllowArtifact,
    CompliancePolicy,
    PackageComplianceResult,
    abspath_no_symlink,
    download_verified_wheels,
    evaluate_package,
    resolve_candidate_origin,
    resolve_wheel_target_platforms,
    select_target_wheels,
)

HOST_SHA = "ccc1f715ef847e853fe850b03a571a0308a37f8c"
SAMPLE_SHA = "a" * 64
SAMPLE_SHA_2 = "b" * 64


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
    content = b"wheel-bytes"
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

    raw = b"dummy-wheel"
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
        return {
            "host_commit": HOST_SHA,
            "tool_error": False,
            "blocked": False,
            "provenance": [{"wheel_sha256": digest}],
            "findings": [],
        }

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
    assert captured["allowlisted"] == [AllowArtifact(sha256=digest, reason="approved native dll")]

    # 若宿主报告里的 host_commit 与配置策略不一致，必须按工具故障拦截，不得签发通过证据
    wrong_host = evaluate_package(
        payload,
        entry,
        policy=policy,
        host_repo=tmp_path,
        fetch=lambda *_, **__: raw,
        runner=lambda **_: {
            "host_commit": "0" * 40,
            "tool_error": False,
            "blocked": False,
            "provenance": [{"wheel_sha256": digest}],
            "findings": [],
        },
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
        runner=lambda **_: {
            "host_commit": HOST_SHA,
            "tool_error": False,
            "blocked": False,
            "provenance": [{"wheel_sha256": SAMPLE_SHA}],
            "findings": [],
        },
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

    win_bytes = b"win-wheel"
    arm_bytes = b"linux-arm64-wheel"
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
        return {
            "host_commit": HOST_SHA,
            "tool_error": False,
            "blocked": False,
            "provenance": [{"wheel_sha256": wheel.sha256}],
            "findings": [],
        }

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
    pure_bytes = b"pure-wheel"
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
            return {
                "host_commit": HOST_SHA,
                "tool_error": False,
                "blocked": True,
                "provenance": [{"wheel_sha256": wheel.sha256}],
                "findings": [
                    {
                        "rule": "BASE-S03",
                        "category": "CORE_DEPENDENCY_CONFLICT",
                        "severity": "BLOCKER",
                        "error": "win32 conditional dependency conflict",
                    }
                ],
            }
        return {
            "host_commit": HOST_SHA,
            "tool_error": False,
            "blocked": False,
            "provenance": [{"wheel_sha256": wheel.sha256}],
            "findings": [],
        }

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

    # 不受支持的目标平台（例如 cp311-win32）由宿主直接阻断，不被市场侧跳过
    bad_bytes = b"unsupported-wheel"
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
        runner=lambda **kw: {
            "host_commit": HOST_SHA,
            "tool_error": False,
            "blocked": True,
            "provenance": [{"wheel_sha256": kw["wheels"][0].sha256}],
            "findings": [
                {
                    "rule": "BASE-S03",
                    "category": "WHEEL_TAG_INCOMPATIBLE",
                    "severity": "BLOCKER",
                    "error": "unsupported python/platform",
                }
            ],
        },
    )
    assert bad_result.status == "fail"
    assert bad_result.blocked is True
    assert bad_result.blocking_rules == ("BASE-S03",)


def test_cli_preview_with_relative_host_paths_produces_catalog_and_evidence(
    project, tmp_path: Path, monkeypatch
) -> None:
    """用真实 CLI 入口 + 真实虚拟环境相对路径走通采集、venv 激活与多目标平台复跑。"""
    monkeypatch.chdir(tmp_path)
    host_dir = Path("rel-host")
    venv_dir = host_dir / ".venv"
    venv.EnvBuilder(symlinks=(os.name != "nt"), with_pip=False).create(venv_dir)
    rel_python = (
        venv_dir / "Scripts" / "python.exe" if os.name == "nt" else venv_dir / "bin" / "python"
    )
    script = host_dir / "scripts" / "plugin_compliance_check.py"
    script.parent.mkdir(parents=True)
    targets_log = tmp_path / "invoked-targets.log"
    script.write_text(
        "import hashlib, json, sys\n"
        "from pathlib import Path\n"
        "expected_venv = (Path.cwd() / '.venv').resolve()\n"
        "actual_prefix = Path(sys.prefix).resolve()\n"
        "assert actual_prefix == expected_venv, (actual_prefix, expected_venv)\n"
        "args = sys.argv[1:]\n"
        "wheel = Path(args[0])\n"
        "assert '--python-version' in args\n"
        "assert args[args.index('--python-version') + 1] == '3.12'\n"
        "target = args[args.index('--target-platform') + 1]\n"
        f"with open({str(targets_log)!r}, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(target + '\\n')\n"
        "sha = hashlib.sha256(wheel.read_bytes()).hexdigest()\n"
        f"print(json.dumps({{'host_commit': '{HOST_SHA}', 'tool_error': False, 'blocked': False, "
        "'provenance': [{'wheel_sha256': sha}], 'findings': []}))\n",
        encoding="utf-8",
    )

    wheel_bytes = b"real-cli-wheel"
    wheel_sha = hashlib.sha256(wheel_bytes).hexdigest()
    pkg_payload = deepcopy(project)
    pkg_payload["urls"] = [
        {
            "packagetype": "bdist_wheel",
            "filename": f"auto_mas_demo-{pkg_payload['info']['version']}-py3-none-any.whl",
            "url": (
                "https://files.pythonhosted.org/packages/x/"
                f"auto_mas_demo-{pkg_payload['info']['version']}-py3-none-any.whl"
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
    assert evidence_doc["host_commit"] == HOST_SHA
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
    script = host_dir / "scripts" / "plugin_compliance_check.py"
    script.parent.mkdir(parents=True)
    script.write_text(
        "import hashlib, json, sys\n"
        "from pathlib import Path\n"
        "wheel = Path(sys.argv[1])\n"
        "sha = hashlib.sha256(wheel.read_bytes()).hexdigest()\n"
        f"print(json.dumps({{'host_commit': '{HOST_SHA}', 'tool_error': False, 'blocked': True, "
        "'provenance': [{'wheel_sha256': sha}], "
        "'findings': [{'rule': 'BASE-S14', 'severity': 'BLOCKER', 'error': 'native'}]}))\n",
        encoding="utf-8",
    )

    wheel_bytes = b"demo-wheel"
    wheel_sha = hashlib.sha256(wheel_bytes).hexdigest()
    pkg_payload = deepcopy(project)
    pkg_payload["urls"] = [
        {
            "packagetype": "bdist_wheel",
            "filename": f"auto_mas_demo-{pkg_payload['info']['version']}-py3-none-any.whl",
            "url": (
                "https://files.pythonhosted.org/packages/x/"
                f"auto_mas_demo-{pkg_payload['info']['version']}-py3-none-any.whl"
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
