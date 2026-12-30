"""Tests for the exploit-chain model + deterministic chain severity uplift."""

from __future__ import annotations

from penthound.tools.reporting.attack_chain import (
    AttackChain,
    ExploitNode,
    build_attack_chain,
    chain_severity_uplift,
)


def test_single_step_is_not_uplifted() -> None:
    sev, why = chain_severity_uplift(["high"])
    assert sev == "high"
    assert "single step" in why


def test_two_step_chain_uplifts_one_band() -> None:
    sev, why = chain_severity_uplift(["medium", "medium"])
    assert sev == "high"
    assert "medium -> high" in why


def test_uplift_uses_worst_step_as_base() -> None:
    # base = max(low, high) = high -> uplift to critical
    sev, _ = chain_severity_uplift(["low", "high"])
    assert sev == "critical"


def test_uplift_capped_at_critical() -> None:
    sev, why = chain_severity_uplift(["critical", "high"])
    assert sev == "critical"
    assert "max severity" in why


def test_no_scored_steps() -> None:
    assert chain_severity_uplift([]) == ("info", "no scored steps")


def test_unknown_bands_ignored() -> None:
    # garbage severities normalize to "info"; two info steps -> uplift to low
    sev, _ = chain_severity_uplift(["bogus", "also-bogus"])
    assert sev == "low"


def test_build_attack_chain_assembles_metadata() -> None:
    nodes = [
        ExploitNode(id="vuln-0001", title="SSRF", severity="medium", attack=["T1190"]),
        ExploitNode(
            id="vuln-0002",
            title="Deserialization RCE",
            severity="high",
            attack=["T1190", "T1059"],
            prerequisite_ids=["vuln-0001"],
            capability_gained=["code_execution"],
        ),
    ]
    chain = build_attack_chain(
        "chain-1", "Unauth RCE via SSRF→deserialization", "capture flag", nodes, scan_id="scan-x"
    )
    assert isinstance(chain, AttackChain)
    assert chain.steps == ["vuln-0001", "vuln-0002"]
    assert chain.base_severity == "high"  # worst single step
    assert chain.chain_severity == "critical"  # uplifted from high
    assert chain.attack_tactics == ["T1059", "T1190"]  # sorted union
    assert chain.scan_id == "scan-x"


# --------------------------------------------------------------------------- #
# stable_id + the report_attack_chain tool (tracer integration)
# --------------------------------------------------------------------------- #


def _tracer_with_findings(tmp_path):
    from penthound.telemetry.tracer import Tracer

    t = Tracer("test-chain")
    t._run_dir = tmp_path  # avoid writing under penthound_runs/
    t.vulnerability_reports = [
        {
            "id": "vuln-0001",
            "title": "SSRF",
            "severity": "medium",
            "cwe": "CWE-918",
            "stable_id": "a",
            "verified": True,
            "judge_verdict": "accepted",
        },
        {
            "id": "vuln-0002",
            "title": "Deser RCE",
            "severity": "high",
            "cwe": "CWE-502",
            "stable_id": "b",
            "verified": True,
            "judge_verdict": "accepted",
        },
    ]
    return t


def test_compute_finding_stable_id_is_deterministic() -> None:
    from penthound.telemetry.tracer import compute_finding_stable_id

    a = compute_finding_stable_id("SQL injection", "/login", "CWE-89")
    assert a == compute_finding_stable_id("SQL injection", "/login", "CWE-89")
    assert len(a) == 16
    assert a != compute_finding_stable_id("SQL injection", "/other", "CWE-89")


def test_report_attack_chain_records_and_uplifts(tmp_path) -> None:
    from penthound.telemetry.tracer import set_global_tracer
    from penthound.tools.reporting.reporting_actions import report_attack_chain

    t = _tracer_with_findings(tmp_path)
    set_global_tracer(t)
    try:
        res = report_attack_chain(
            name="Unauth RCE via SSRF+deser",
            objective="capture flag",
            finding_ids="vuln-0001,vuln-0002",
            capability_gained="code_execution",
        )
    finally:
        set_global_tracer(None)
    assert res["success"] is True
    assert res["judge_verdict"] == "accepted"
    assert len(t.exploit_chains) == 1
    chain = t.exploit_chains[0]
    assert chain["steps"] == ["vuln-0001", "vuln-0002"]
    assert chain["base_severity"] == "high"
    assert chain["chain_severity"] == "critical"  # uplifted from high
    assert chain["judge_verdict"] == "accepted"
    assert (tmp_path / "exploit_chains.json").exists()
    assert (tmp_path / "attack_graph.json").exists()


def test_report_attack_chain_rejects_short_and_unknown(tmp_path) -> None:
    from penthound.telemetry.tracer import set_global_tracer
    from penthound.tools.reporting.reporting_actions import report_attack_chain

    t = _tracer_with_findings(tmp_path)
    set_global_tracer(t)
    try:
        assert report_attack_chain("n", "o", "vuln-0001")["success"] is False  # needs >=2
        assert (
            report_attack_chain("n", "o", "vuln-0001,vuln-9999")["success"] is False
        )  # unknown id
        assert t.exploit_chains == []  # nothing recorded on failure
    finally:
        set_global_tracer(None)


def test_report_attack_chain_rejects_unverified_steps(tmp_path) -> None:
    from penthound.telemetry.tracer import set_global_tracer
    from penthound.tools.reporting.reporting_actions import report_attack_chain

    t = _tracer_with_findings(tmp_path)
    t.vulnerability_reports[0]["judge_verdict"] = "needs_evidence"
    t.vulnerability_reports[0]["verified"] = False
    set_global_tracer(t)
    try:
        res = report_attack_chain(
            name="Unproven chain",
            objective="capture flag",
            finding_ids="vuln-0001,vuln-0002",
        )
    finally:
        set_global_tracer(None)
    assert res["success"] is False
    assert res["judge_verdict"] == "rejected"
    assert t.exploit_chains == []


def test_report_attack_chain_rejects_unmet_preconditions(tmp_path) -> None:
    from penthound.telemetry.tracer import set_global_tracer
    from penthound.tools.reporting.reporting_actions import report_attack_chain

    t = _tracer_with_findings(tmp_path)
    # Step 2 requires credentials that step 1 (SSRF) never provides.
    t.vulnerability_reports[1]["preconditions"] = ["credentials"]
    set_global_tracer(t)
    try:
        res = report_attack_chain(
            name="Broken capability chain",
            objective="capture flag",
            finding_ids="vuln-0001,vuln-0002",
        )
    finally:
        set_global_tracer(None)
    assert res["success"] is False
    assert res["judge_verdict"] == "rejected"
    assert any("unmet precondition" in reason for reason in res["judge_reasons"])
    assert t.exploit_chains == []


def test_report_attack_chain_accepts_satisfied_preconditions(tmp_path) -> None:
    from penthound.telemetry.tracer import set_global_tracer
    from penthound.tools.reporting.reporting_actions import report_attack_chain

    t = _tracer_with_findings(tmp_path)
    # SSRF (CWE-918) grants internal_http + network_access.
    t.vulnerability_reports[1]["preconditions"] = ["internal_http"]
    set_global_tracer(t)
    try:
        res = report_attack_chain(
            name="SSRF to RCE",
            objective="code execution",
            finding_ids="vuln-0001,vuln-0002",
        )
    finally:
        set_global_tracer(None)
    assert res["success"] is True
    graph = t.get_attack_graph_dict()
    assert graph["chains"] and graph["chains"][0]["steps"] == ["vuln-0001", "vuln-0002"]
