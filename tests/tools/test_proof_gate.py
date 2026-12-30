"""Tests for the proof engine, independent judge gate, and proof-backed attack graph."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from penthound.tools.reporting.attack_graph import (
    AttackAction,
    AttackGraph,
    action_from_report,
    capabilities_for_cwe,
    expand_capabilities,
    parse_capability_list,
    validate_chain_sequence,
)
from penthound.tools.reporting.judge import judge_chain_findings, judge_proof
from penthound.tools.reporting.poc_verifier import (
    evaluate_success_criterion,
    verify_poc_script,
)
from penthound.tools.reporting.proof import (
    build_proof_certificate,
    verify_certificate,
)


def _agent_state() -> SimpleNamespace:
    return SimpleNamespace(
        agent_id="agent_test01",
        sandbox_id="sandbox-1",
        sandbox_token="token",
        sandbox_info={"tool_server_port": 18080},
        scan_id="scan-1",
    )


_CVSS = (
    "<attack_vector>N</attack_vector>"
    "<attack_complexity>L</attack_complexity>"
    "<privileges_required>N</privileges_required>"
    "<user_interaction>N</user_interaction>"
    "<scope>U</scope>"
    "<confidentiality>H</confidentiality>"
    "<integrity>H</integrity>"
    "<availability>N</availability>"
)
_MARKER_CRITERION = "<type>output_contains</type><expect>PROOF-MARKER</expect>"
_PROVEN_VERIFICATION: dict[str, Any] = {
    "verified": True,
    "verification_status": "proven",
    "verification_evidence": {
        "executor": "terminal_execute",
        "stdout": "PROOF-MARKER ok",
        "stderr": "",
        "exit_code": 0,
        "status": "completed",
        "verification_status": "proven",
        "criterion_type": "output_contains",
        "criterion_detail": "marker present: 'PROOF-MARKER'",
    },
}


# --------------------------------------------------------------------------- #
# Proof engine: hardened oracle soundness
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("status", "expected"),
    [("running", "unverified"), ("timeout", "unverified"), ("error", "unverified")],
)
def test_unfinished_execution_is_never_proven(status: str, expected: str) -> None:
    vstatus, _ = evaluate_success_criterion(
        _MARKER_CRITERION,
        {"status": status, "stdout": "PROOF-MARKER", "exit_code": None},
    )
    assert vstatus == expected


def test_output_contains_still_requires_completed_status() -> None:
    # Missing status means the harness cannot establish a completed run.
    vstatus, _ = evaluate_success_criterion(_MARKER_CRITERION, {"stdout": "PROOF-MARKER"})
    assert vstatus == "unverified"


def test_output_absent_requires_clean_exit() -> None:
    criterion = "<type>output_absent</type><forbid>BLOCKED</forbid>"
    # A crashing script produces empty output; absence of the marker means nothing.
    vstatus, detail = evaluate_success_criterion(
        criterion, {"status": "completed", "stdout": "", "stderr": "boom", "exit_code": 1}
    )
    assert vstatus == "refuted"
    assert "exit_code=1" in detail
    ok, _ = evaluate_success_criterion(
        criterion, {"status": "completed", "stdout": "ok", "exit_code": 0}
    )
    assert ok == "proven"


def test_differential_attack_crash_is_refuted_and_control_crash_unverified() -> None:
    criterion = (
        "<type>differential</type>"
        "<present_in_attack>admin</present_in_attack>"
        "<absent_in_control>admin</absent_in_control>"
    )
    bad_attack, _ = evaluate_success_criterion(
        criterion,
        {"status": "completed", "stdout": "admin", "exit_code": 2},
        {"status": "completed", "stdout": "none", "exit_code": 0},
    )
    assert bad_attack == "refuted"
    bad_control, _ = evaluate_success_criterion(
        criterion,
        {"status": "completed", "stdout": "admin", "exit_code": 0},
        {"status": "completed", "stdout": "admin", "exit_code": 1},
    )
    assert bad_control == "unverified"


def test_race_divergence_honors_explicit_zero_max_control() -> None:
    criterion = (
        "<type>race_divergence</type>"
        "<max_control_successes>0</max_control_successes>"
    )
    vstatus, detail = evaluate_success_criterion(
        criterion,
        {
            "status": "completed",
            "stdout": "attack_success=3\ncontrol_success=1",
            "exit_code": 0,
        },
    )
    assert vstatus == "refuted"
    assert "control successes 1 > allowed 0" in detail


def test_time_delta_rejects_failed_attack_execution() -> None:
    criterion = (
        "<type>time_delta</type><min_delta_seconds>2</min_delta_seconds>"
        "<control_label>control=</control_label><attack_label>attack=</attack_label>"
    )
    vstatus, _ = evaluate_success_criterion(
        criterion,
        {
            "status": "completed",
            "stdout": "control=0.1\nattack=5.0",
            "exit_code": 1,
        },
    )
    assert vstatus == "refuted"


@pytest.mark.asyncio
async def test_verify_poc_returns_valid_certificate() -> None:
    with patch(
        "penthound.tools.executor.execute_tool",
        new=AsyncMock(
            return_value={
                "content": "PROOF-MARKER",
                "status": "completed",
                "exit_code": 0,
            }
        ),
    ):
        result = await verify_poc_script(
            "echo PROOF-MARKER", _agent_state(), _MARKER_CRITERION
        )

    assert result["verified"] is True
    certificate = result["proof_certificate"]
    assert certificate["proof_status"] == "proven"
    assert certificate["certificate_id"].startswith("proof-")
    assert certificate["poc_sha256"]
    assert certificate["criterion_sha256"]
    assert verify_certificate(certificate) is True
    tampered = {**certificate, "proof_status": "refuted"}
    assert verify_certificate(tampered) is False


def test_certificate_digest_is_deterministic_and_metadata_independent() -> None:
    kwargs: dict[str, Any] = {
        "verification_status": "proven",
        "verification_evidence": {"status": "completed", "stdout": "PROOF-MARKER"},
        "poc_script_code": "echo PROOF-MARKER",
        "success_criterion": _MARKER_CRITERION,
        "poc_kind": "shell",
    }
    first = build_proof_certificate(**kwargs, report_id="vuln-0001", generated_at="t1")
    second = build_proof_certificate(**kwargs, report_id="vuln-0002", generated_at="t2")
    assert first.digest == second.digest
    assert first.certificate_id == second.certificate_id
    assert verify_certificate(first) is True


# --------------------------------------------------------------------------- #
# Judge gate
# --------------------------------------------------------------------------- #


def test_judge_accepts_independently_reproducible_proof() -> None:
    result = judge_proof(
        verification_status="proven",
        verification_evidence=_PROVEN_VERIFICATION["verification_evidence"],
        poc_script_code="echo PROOF-MARKER",
        success_criterion=_MARKER_CRITERION,
    )
    assert result.verdict == "accepted"
    assert result.accepted is True
    assert result.confidence == 1.0
    assert result.reasons == []
    assert all(check.passed for check in result.checks)


def test_judge_rejects_refuted_proof() -> None:
    result = judge_proof(
        verification_status="refuted",
        verification_evidence={
            "status": "completed",
            "stdout": "nope",
            "stderr": "",
            "exit_code": 0,
            "verification_status": "refuted",
        },
        poc_script_code="echo nope",
        success_criterion=_MARKER_CRITERION,
    )
    assert result.verdict == "rejected"
    assert result.accepted is False
    assert result.required_actions


def test_judge_needs_evidence_without_criterion() -> None:
    result = judge_proof(
        verification_status="unverified",
        verification_evidence={
            "status": "completed",
            "stdout": "PROOF-MARKER",
            "exit_code": 0,
            "verification_status": "unverified",
        },
        poc_script_code="echo PROOF-MARKER",
        success_criterion=None,
    )
    assert result.verdict == "needs_evidence"
    assert result.accepted is False
    assert any("criterion_declared" in reason for reason in result.reasons)
    assert result.required_actions


def test_judge_does_not_trust_proven_claim_without_evidence_marker() -> None:
    result = judge_proof(
        verification_status="proven",
        verification_evidence={
            "status": "completed",
            "stdout": "no marker here",
            "exit_code": 0,
            "verification_status": "proven",
        },
        poc_script_code="echo nope",
        success_criterion=_MARKER_CRITERION,
    )
    assert result.accepted is False
    assert result.verdict == "rejected"
    failed = {c.name for c in result.checks if not c.passed}
    assert "oracle_proven" in failed
    assert "verdict_consistent" in failed


def test_judge_accepts_control_aware_differential_evidence() -> None:
    criterion = (
        "<type>differential</type>"
        "<present_in_attack>admin_session</present_in_attack>"
        "<absent_in_control>admin_session</absent_in_control>"
    )
    result = judge_proof(
        verification_status="proven",
        verification_evidence={
            "status": "completed",
            "stdout": "admin_session=abc",
            "control_stdout": "anonymous",
            "control_exit_code": 0,
            "exit_code": 0,
            "verification_status": "proven",
        },
        poc_script_code="curl attack",
        success_criterion=criterion,
        control_script_code="curl benign",
    )
    assert result.verdict == "accepted"


# --------------------------------------------------------------------------- #
# Proof-backed attack graph
# --------------------------------------------------------------------------- #


def test_capability_parsing_and_implications() -> None:
    assert parse_capability_list(" SSRF, internal-http ;ssrf ") == ["ssrf", "internal_http"]
    assert "file_read" in expand_capabilities({"code_execution"})
    assert capabilities_for_cwe("cwe-918") == ["ssrf", "internal_http"]
    assert capabilities_for_cwe("not-a-cwe") == []


def test_graph_rejects_non_accepted_action_and_finds_path_with_preconditions() -> None:
    graph = AttackGraph()
    rejected = AttackAction(
        action_id="vuln-0000",
        title="Unproven",
        judge_verdict="needs_evidence",
        effects=["credentials"],
    )
    assert graph.add_action(rejected) is False
    assert graph.actions == {}

    first = action_from_report(
        {
            "id": "vuln-0001",
            "title": "SSRF",
            "severity": "medium",
            "cwe": "CWE-918",
            "judge_verdict": "accepted",
        }
    )
    second = action_from_report(
        {
            "id": "vuln-0002",
            "title": "RCE via internal service",
            "severity": "high",
            "cwe": "CWE-78",
            "judge_verdict": "accepted",
            "preconditions": "internal_http",
        }
    )
    assert graph.add_action(first) is True
    assert graph.add_action(second) is True

    paths = graph.find_paths("code_execution")
    assert paths == [{"actions": ["vuln-0001", "vuln-0002"], "steps": 2}]
    # Existing capability in start facts yields the empty path.
    assert graph.find_paths("network_access")[0]["actions"] == ["vuln-0001"]
    assert graph.find_paths("nonexistent_goal") == []
    assert graph.unmet_preconditions() == {}

    summary = graph.summary()
    assert summary["actions_count"] == 2
    assert "code_execution" in summary["reachable_capabilities"]
    assert any(
        e["source"] == "vuln-0001" and e["target"] == "vuln-0002" and e["via"] == "internal_http"
        for e in summary["edges"]
    )


def test_graph_reports_unmet_preconditions_and_validate_chain() -> None:
    action = action_from_report(
        {
            "id": "vuln-0001",
            "title": "Needs creds",
            "cwe": "CWE-78",
            "judge_verdict": "accepted",
            "preconditions": "credentials",
        }
    )
    graph = AttackGraph()
    graph.add_action(action)
    assert graph.unmet_preconditions() == {"vuln-0001": ["credentials"]}
    assert graph.find_paths("code_execution") == []
    problems = validate_chain_sequence([action])
    assert problems
    assert "unmet precondition" in problems[0]


def test_graph_roundtrip_persistence() -> None:
    graph = AttackGraph()
    graph.add_action(
        action_from_report({"id": "vuln-0001", "cwe": "CWE-79", "judge_verdict": "accepted"})
    )
    restored = AttackGraph.from_dict(json.loads(json.dumps(graph.to_dict())))
    assert restored.actions["vuln-0001"].effects == ["xss"]
    assert restored.find_paths("xss") == [{"actions": ["vuln-0001"], "steps": 1}]
    assert AttackGraph.from_dict({"bad": "shape"}).actions == {}


def test_judge_chain_findings_requires_acceptance() -> None:
    accepted = {"id": "vuln-0001", "judge_verdict": "accepted", "verified": True}
    pending = {"id": "vuln-0002", "judge_verdict": "needs_evidence", "verified": False}
    ok = judge_chain_findings([accepted])
    assert ok.accepted is True
    bad = judge_chain_findings([accepted, pending])
    assert bad.accepted is False
    assert bad.verdict == "rejected"


# --------------------------------------------------------------------------- #
# End-to-end reporting integration: judge gate + certificate + graph artifacts
# --------------------------------------------------------------------------- #


def _report(
    title: str,
    cwe: str,
    *,
    preconditions: str | None = None,
    capabilities_gained: str | None = None,
) -> dict[str, Any]:
    return {
        "title": title,
        "description": "Desc",
        "impact": "Impact",
        "target": "https://example.com",
        "technical_analysis": "Analysis",
        "poc_description": "PoC",
        "poc_script_code": "echo PROOF-MARKER",
        "remediation_steps": "Fix it",
        "cvss_breakdown": _CVSS,
        "success_criterion": _MARKER_CRITERION,
        "cwe": cwe,
        "preconditions": preconditions,
        "capabilities_gained": capabilities_gained,
        "agent_state": _agent_state(),
    }


def test_create_report_judge_gate_certificate_and_attack_graph(tmp_path: Path) -> None:
    from penthound.telemetry.tracer import Tracer, set_global_tracer
    from penthound.tools.reporting.reporting_actions import (
        create_vulnerability_report,
        query_attack_graph,
    )
    from penthound.web.services.run_loader import (
        load_attack_graph,
        load_proof_certificate,
        parse_vuln_markdown,
    )

    tracer = Tracer("proof-gate-run")
    set_global_tracer(tracer)
    try:
        with (
            patch("penthound.llm.dedupe.check_duplicate", return_value={"is_duplicate": False}),
            patch(
                "penthound.tools.reporting.poc_verifier.verify_poc_script_sync",
                return_value=_PROVEN_VERIFICATION,
            ),
            patch("penthound.integrations.defectdojo.push_finding"),
        ):
            first = create_vulnerability_report(
                **_report("SSRF", "CWE-918", capabilities_gained="internal_http")
            )
            second = create_vulnerability_report(
                **_report(
                    "RCE",
                    "CWE-78",
                    preconditions="internal_http",
                    capabilities_gained="code_execution",
                )
            )

        assert first["success"] is True
        assert first["verified"] is True
        assert first["judge_verdict"] == "accepted"
        assert first["proof_certificate_id"].startswith("proof-")
        assert second["judge_verdict"] == "accepted"

        report = tracer.vulnerability_reports[0]
        assert report["judge_verdict"] == "accepted"
        assert report["proof_status"] == "proven"
        assert report["proof_certificate_id"] == first["proof_certificate_id"]

        run_dir = tracer.get_run_dir()
        certificate = load_proof_certificate(run_dir, "vuln-0001")
        assert certificate is not None
        assert certificate["report_id"] == "vuln-0001"
        assert verify_certificate(certificate) is True

        parsed = parse_vuln_markdown(run_dir / "vulnerabilities" / "vuln-0001.md")
        assert parsed["proof_status"] == "proven"
        assert parsed["judge_verdict"] == "accepted"
        assert parsed["proof_certificate_id"] == first["proof_certificate_id"]

        disk_graph = load_attack_graph(run_dir)
        assert set(disk_graph["actions"]) == {"vuln-0001", "vuln-0002"}
        assert any(
            edge["source"] == "vuln-0001" and edge["target"] == "vuln-0002"
            for edge in disk_graph["edges"]
        )

        summary = query_attack_graph(action="summary")
        assert summary["success"] is True
        assert summary["actions_count"] == 2
        assert "code_execution" in summary["reachable_capabilities"]

        paths = query_attack_graph(action="find_paths", goal_capabilities="code_execution")
        assert paths["success"] is True
        assert paths["paths"] == [{"actions": ["vuln-0001", "vuln-0002"], "steps": 2}]

        missing_goal = query_attack_graph(action="find_paths")
        assert missing_goal["success"] is False
    finally:
        set_global_tracer(None)


def test_create_report_refuted_is_rejected_and_not_in_graph(tmp_path: Path) -> None:
    from penthound.telemetry.tracer import Tracer, set_global_tracer
    from penthound.tools.reporting.reporting_actions import create_vulnerability_report

    tracer = Tracer("proof-rejected-run")
    set_global_tracer(tracer)
    refuted = {
        "verified": False,
        "verification_status": "refuted",
        "verification_evidence": {
            "status": "completed",
            "stdout": "echo nope",
            "stderr": "",
            "exit_code": 0,
            "verification_status": "refuted",
            "criterion_type": "output_contains",
            "criterion_detail": "expected marker not found in PoC stdout: 'PROOF-MARKER'",
        },
    }
    try:
        with (
            patch("penthound.llm.dedupe.check_duplicate", return_value={"is_duplicate": False}),
            patch(
                "penthound.tools.reporting.poc_verifier.verify_poc_script_sync",
                return_value=refuted,
            ),
            patch("penthound.integrations.defectdojo.push_finding"),
        ):
            result = create_vulnerability_report(**_report("Refuted", "CWE-79"))
    finally:
        set_global_tracer(None)

    assert result["success"] is True  # recorded for audit, never dropped
    assert result["verified"] is False
    assert result["judge_verdict"] == "rejected"
    assert result["warning"] == "verification_refuted"
    assert tracer.vulnerability_reports[0]["judge_verdict"] == "rejected"
    assert tracer.get_attack_graph_dict()["actions"] == {}
