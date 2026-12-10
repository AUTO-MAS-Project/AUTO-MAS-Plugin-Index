"""市场侧合规复跑、SHA-256 绑定与准入策略的回归测试。"""

import hashlib
import json
from copy import deepcopy
from pathlib import Path

import pytest

from plugin_index.collect import collect
from plugin_index.compliance import (
    AllowArtifact,
    CompliancePolicy,
    PackageComplianceResult,
    download_verified_wheels,
    evaluate_package,
    resolve_candidate_origin,
    select_target_wheels,
)

HOST_SHA = "2ee887e539f6c434636da1567013d8b9b4a376b6"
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


def test_resolve_candidate_origin_and_evaluate_package_provenance_check(tmp_path: Path) -> None:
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
            "tool_error": False,
            "blocked": False,
            "provenance": [{"wheel_sha256": digest}],
            "findings": [],
        }

    result = evaluate_package(
        policy=policy,
        payload=payload,
        entry=entry,
        host_repo=tmp_path,
        fetch=lambda *_, **__: raw,
        runner=fake_runner,
    )
    assert result.status == "pass"
    assert result.candidate_origin == "community"
    assert captured["allowlisted"] == [AllowArtifact(sha256=digest, reason="approved native dll")]

    # 若宿主报告里的 wheel_sha256 与实际下载文件不一致，必须报错而不是放行
    mismatch = evaluate_package(
        policy=policy,
        payload=payload,
        entry=entry,
        host_repo=tmp_path,
        fetch=lambda *_, **__: raw,
        runner=lambda **_: {
            "tool_error": False,
            "blocked": False,
            "provenance": [{"wheel_sha256": SAMPLE_SHA}],
            "findings": [],
        },
    )
    assert mismatch.status == "error"
    assert mismatch.tool_error is True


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
