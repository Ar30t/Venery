"""Tests for automated PoC verification."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from penthound.tools.reporting.poc_verifier import (
    _MAX_VERIFY_REPEAT,
    detect_poc_kind,
    verify_poc_script,
    verify_poc_script_sync,
)


def _agent_state() -> SimpleNamespace:
    return SimpleNamespace(
        agent_id="agent_test01",
        sandbox_id="sandbox-1",
        sandbox_token="token",
        sandbox_info={"tool_server_port": 18080},
        scan_id="scan-1",
    )


def test_detect_poc_kind_shell() -> None:
    assert detect_poc_kind("curl -s https://example.com") == "shell"
    assert detect_poc_kind("#!/bin/bash\necho hi") == "shell"


def test_detect_poc_kind_python() -> None:
    assert detect_poc_kind("import requests\nprint('ok')") == "python"
    assert detect_poc_kind('#!/usr/bin/env python3\nprint("ok")') == "python"


@pytest.mark.asyncio
async def test_verify_poc_skips_without_sandbox() -> None:
    result = await verify_poc_script("curl https://example.com", None)

    assert result["verified"] is False
    assert result["verification_evidence"]["status"] == "skipped"
    assert result["verification_evidence"]["reason"] == "sandbox_unavailable"


@pytest.mark.asyncio
async def test_verify_poc_shell_proven_by_marker() -> None:
    criterion = "<type>output_contains</type><expect>penthound-ok</expect>"
    with patch(
        "penthound.tools.executor.execute_tool",
        new=AsyncMock(
            return_value={
                "content": "penthound-ok",
                "command": "echo penthound-ok",
                "status": "completed",
                "exit_code": 0,
            }
        ),
    ) as mock_execute:
        result = await verify_poc_script("echo penthound-ok", _agent_state(), criterion)

    assert result["verified"] is True
    assert result["verification_status"] == "proven"
    assert result["verification_evidence"]["verification_status"] == "proven"
    assert result["verification_evidence"]["criterion_type"] == "output_contains"
    assert "penthound-ok" in result["verification_evidence"]["stdout"]
    mock_execute.assert_called_once()
    assert mock_execute.call_args.args[0] == "terminal_execute"


@pytest.mark.asyncio
async def test_verify_poc_refuted_when_marker_absent() -> None:
    """PoC runs cleanly (exit 0) but the declared marker never appears: refuted."""
    criterion = "<type>output_contains</type><expect>SECRET-LEAKED</expect>"
    with patch(
        "penthound.tools.executor.execute_tool",
        new=AsyncMock(
            return_value={
                "content": "hello world",
                "command": "echo hello world",
                "status": "completed",
                "exit_code": 0,
            }
        ),
    ):
        result = await verify_poc_script("echo hello world", _agent_state(), criterion)

    assert result["verified"] is False
    assert result["verification_status"] == "refuted"
    assert "SECRET-LEAKED" in result["verification_evidence"]["criterion_detail"]


@pytest.mark.asyncio
async def test_verify_poc_unverified_without_criterion() -> None:
    """Exit 0 alone must NOT prove a finding — no criterion means unverified."""
    with patch(
        "penthound.tools.executor.execute_tool",
        new=AsyncMock(
            return_value={
                "content": "anything",
                "command": "echo anything",
                "status": "completed",
                "exit_code": 0,
            }
        ),
    ):
        result = await verify_poc_script("echo anything", _agent_state())

    assert result["verified"] is False
    assert result["verification_status"] == "unverified"
    assert result["verification_evidence"]["criterion_detail"] == "no_success_criterion"


@pytest.mark.asyncio
async def test_verify_poc_exit_code_criterion_refuted() -> None:
    criterion = "<type>exit_code</type><expect_exit_code>0</expect_exit_code>"
    with patch(
        "penthound.tools.executor.execute_tool",
        new=AsyncMock(
            return_value={
                "content": "",
                "command": "false",
                "status": "completed",
                "exit_code": 1,
            }
        ),
    ):
        result = await verify_poc_script("false", _agent_state(), criterion)

    assert result["verified"] is False
    assert result["verification_status"] == "refuted"
    assert result["verification_evidence"]["exit_code"] == 1


@pytest.mark.asyncio
async def test_verify_poc_python_proven_by_marker() -> None:
    criterion = "<type>output_contains</type><expect>42</expect>"
    mock_execute = AsyncMock(
        side_effect=[
            {"stdout": "42\n", "stderr": "", "session_id": "poc_verify_abc"},
            {"message": "closed", "session_id": "poc_verify_abc"},
        ]
    )
    with patch("penthound.tools.executor.execute_tool", new=mock_execute):
        result = await verify_poc_script("print(42)", _agent_state(), criterion)

    assert result["verified"] is True
    assert result["verification_status"] == "proven"
    assert result["verification_evidence"]["executor"] == "python_action"
    assert "42" in result["verification_evidence"]["stdout"]
    assert mock_execute.call_count == 2


@pytest.mark.asyncio
async def test_verify_poc_python_error_is_unverified() -> None:
    """Execution error means the oracle cannot judge: unverified, not refuted."""
    criterion = "<type>output_contains</type><expect>ok</expect>"
    mock_execute = AsyncMock(
        side_effect=[
            {"stdout": "", "stderr": "NameError: x", "session_id": "poc_verify_abc"},
            {"message": "closed", "session_id": "poc_verify_abc"},
        ]
    )
    with patch("penthound.tools.executor.execute_tool", new=mock_execute):
        result = await verify_poc_script("print(x)", _agent_state(), criterion)

    assert result["verified"] is False
    assert result["verification_status"] == "unverified"
    assert result["verification_evidence"]["criterion_detail"] == "poc_execution_error"
    assert "NameError" in result["verification_evidence"]["stderr"]


@pytest.mark.asyncio
async def test_verify_poc_time_delta_proven() -> None:
    criterion = (
        "<type>time_delta</type><min_delta_seconds>4</min_delta_seconds>"
        "<control_label>control=</control_label><attack_label>attack=</attack_label>"
    )
    with patch(
        "penthound.tools.executor.execute_tool",
        new=AsyncMock(
            return_value={
                "content": "control=0.10\nattack=5.20\n",
                "command": "bash poc.sh",
                "status": "completed",
                "exit_code": 0,
            }
        ),
    ):
        result = await verify_poc_script("bash poc.sh", _agent_state(), criterion)

    assert result["verified"] is True
    assert result["verification_status"] == "proven"


@pytest.mark.asyncio
async def test_verify_poc_differential_proven_with_control() -> None:
    criterion = (
        "<type>differential</type>"
        "<present_in_attack>id=1 admin</present_in_attack>"
        "<absent_in_control>id=1 admin</absent_in_control>"
    )
    # control runs first (benign), then attack.
    mock_execute = AsyncMock(
        side_effect=[
            {"content": "no rows", "status": "completed", "exit_code": 0},  # control
            {"content": "id=1 admin", "status": "completed", "exit_code": 0},  # attack
        ]
    )
    with patch("penthound.tools.executor.execute_tool", new=mock_execute):
        result = await verify_poc_script(
            "curl attack", _agent_state(), criterion, control_script_code="curl benign"
        )

    assert result["verified"] is True
    assert result["verification_status"] == "proven"
    assert result["verification_evidence"]["control_exit_code"] == 0
    assert mock_execute.call_count == 2


@pytest.mark.asyncio
async def test_verify_poc_differential_unverified_without_control() -> None:
    criterion = "<type>differential</type><present_in_attack>x</present_in_attack>"
    with patch(
        "penthound.tools.executor.execute_tool",
        new=AsyncMock(return_value={"content": "x", "status": "completed", "exit_code": 0}),
    ):
        result = await verify_poc_script("curl attack", _agent_state(), criterion)

    assert result["verified"] is False
    assert result["verification_status"] == "unverified"


@pytest.mark.asyncio
async def test_verify_poc_marker_only_in_stderr_is_refuted() -> None:
    """A success marker that appears only in an stderr error trace must NOT prove the
    finding — positive markers are matched on stdout only (regression guard)."""
    criterion = "<type>output_contains</type><expect>MARKER-X</expect>"
    with patch(
        "penthound.tools.executor.execute_tool",
        new=AsyncMock(
            return_value={
                "content": "",  # stdout empty
                "error": "Traceback: MARKER-X happened during a failed request",
                "command": "bash poc.sh",
                "status": "completed",
                "exit_code": 0,
            }
        ),
    ):
        result = await verify_poc_script("bash poc.sh", _agent_state(), criterion)

    assert result["verified"] is False
    assert result["verification_status"] == "refuted"


@pytest.mark.asyncio
async def test_verify_poc_time_delta_proven_with_separate_control() -> None:
    """time_delta reads the control timing from the dedicated control run, not from
    the attack output (regression guard for the control-evidence wiring)."""
    criterion = (
        "<type>time_delta</type><min_delta_seconds>4</min_delta_seconds>"
        "<control_label>control=</control_label><attack_label>attack=</attack_label>"
    )
    mock_execute = AsyncMock(
        side_effect=[
            {"content": "control=0.10", "status": "completed", "exit_code": 0},  # control run
            {"content": "attack=5.20", "status": "completed", "exit_code": 0},  # attack run
        ]
    )
    with patch("penthound.tools.executor.execute_tool", new=mock_execute):
        result = await verify_poc_script(
            "bash attack.sh", _agent_state(), criterion, control_script_code="bash control.sh"
        )

    assert result["verified"] is True
    assert result["verification_status"] == "proven"
    assert mock_execute.call_count == 2


# --------------------------------------------------------------------------- #
# race_divergence criterion
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_verify_poc_race_divergence_proven_with_control() -> None:
    """Concurrent burst over-succeeds (attack=3) where the sequential baseline does
    not (control=1): the auth-race invariant is proven."""
    criterion = "<type>race_divergence</type>"
    mock_execute = AsyncMock(
        side_effect=[
            {"content": "control_success=1", "status": "completed", "exit_code": 0},  # control
            {"content": "attack_success=3", "status": "completed", "exit_code": 0},  # attack
        ]
    )
    with patch("penthound.tools.executor.execute_tool", new=mock_execute):
        result = await verify_poc_script(
            "bash attack.sh", _agent_state(), criterion, control_script_code="bash control.sh"
        )

    assert result["verified"] is True
    assert result["verification_status"] == "proven"
    assert result["verification_evidence"]["criterion_type"] == "race_divergence"
    assert mock_execute.call_count == 2


@pytest.mark.asyncio
async def test_verify_poc_race_divergence_refuted_no_over_success() -> None:
    """The concurrent run yields only one success — no divergence, so refuted."""
    criterion = "<type>race_divergence</type>"
    mock_execute = AsyncMock(
        side_effect=[
            {"content": "control_success=1", "status": "completed", "exit_code": 0},
            {"content": "attack_success=1", "status": "completed", "exit_code": 0},
        ]
    )
    with patch("penthound.tools.executor.execute_tool", new=mock_execute):
        result = await verify_poc_script(
            "bash attack.sh", _agent_state(), criterion, control_script_code="bash control.sh"
        )

    assert result["verified"] is False
    assert result["verification_status"] == "refuted"
    assert "no concurrent over-success" in result["verification_evidence"]["criterion_detail"]


@pytest.mark.asyncio
async def test_verify_poc_race_divergence_self_contained() -> None:
    """A single PoC that prints BOTH counts needs no separate control script."""
    criterion = "<type>race_divergence</type>"
    with patch(
        "penthound.tools.executor.execute_tool",
        new=AsyncMock(
            return_value={
                "content": "control_success=1\nattack_success=2",
                "status": "completed",
                "exit_code": 0,
            }
        ),
    ):
        result = await verify_poc_script("bash poc.sh", _agent_state(), criterion)

    assert result["verified"] is True
    assert result["verification_status"] == "proven"


@pytest.mark.asyncio
async def test_verify_poc_race_divergence_refuted_when_control_over_succeeds() -> None:
    """If the sequential baseline already over-succeeds, the behaviour is not a race."""
    criterion = "<type>race_divergence</type>"
    with patch(
        "penthound.tools.executor.execute_tool",
        new=AsyncMock(
            return_value={
                "content": "control_success=2\nattack_success=3",
                "status": "completed",
                "exit_code": 0,
            }
        ),
    ):
        result = await verify_poc_script("bash poc.sh", _agent_state(), criterion)

    assert result["verified"] is False
    assert result["verification_status"] == "refuted"
    assert "baseline already" in result["verification_evidence"]["criterion_detail"]


@pytest.mark.asyncio
async def test_verify_poc_race_divergence_unverified_without_counts() -> None:
    """No parsable counts in output → the oracle cannot judge (unverified)."""
    criterion = "<type>race_divergence</type>"
    with patch(
        "penthound.tools.executor.execute_tool",
        new=AsyncMock(
            return_value={"content": "nothing labeled here", "status": "completed", "exit_code": 0}
        ),
    ):
        result = await verify_poc_script("bash poc.sh", _agent_state(), criterion)

    assert result["verified"] is False
    assert result["verification_status"] == "unverified"


# --------------------------------------------------------------------------- #
# best-of-N repeat verification
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_verify_poc_repeat_proven_on_later_attempt() -> None:
    """A probabilistic PoC that misses the first run but wins the second is proven —
    the oracle owns the retry loop instead of the script."""
    criterion = "<type>output_contains</type><expect>WIN</expect><repeat>3</repeat>"
    mock_execute = AsyncMock(
        side_effect=[
            {"content": "nope", "status": "completed", "exit_code": 0},  # attempt 1: miss
            {"content": "WIN", "status": "completed", "exit_code": 0},  # attempt 2: hit
        ]
    )
    with patch("penthound.tools.executor.execute_tool", new=mock_execute):
        result = await verify_poc_script("bash poc.sh", _agent_state(), criterion)

    assert result["verified"] is True
    assert result["verification_status"] == "proven"
    assert result["verification_evidence"]["attempts_run"] == 2
    assert result["verification_evidence"]["hits"] == 1
    assert "WIN" in result["verification_evidence"]["stdout"]  # winning attempt's evidence kept
    assert mock_execute.call_count == 2  # stops as soon as it wins


@pytest.mark.asyncio
async def test_verify_poc_repeat_refuted_after_all_attempts() -> None:
    """Every attempt misses → refuted, and attempts_run reflects the full budget."""
    criterion = "<type>output_contains</type><expect>WIN</expect><repeat>3</repeat>"
    mock_execute = AsyncMock(
        return_value={"content": "nope", "status": "completed", "exit_code": 0}
    )
    with patch("penthound.tools.executor.execute_tool", new=mock_execute):
        result = await verify_poc_script("bash poc.sh", _agent_state(), criterion)

    assert result["verified"] is False
    assert result["verification_status"] == "refuted"
    assert result["verification_evidence"]["attempts_run"] == 3
    assert result["verification_evidence"]["hits"] == 0
    assert mock_execute.call_count == 3


@pytest.mark.asyncio
async def test_verify_poc_repeat_min_hits_requires_multiple_wins() -> None:
    """<min_hits> requires K wins before proving; two hits across three attempts."""
    criterion = (
        "<type>output_contains</type><expect>WIN</expect><repeat>4</repeat><min_hits>2</min_hits>"
    )
    mock_execute = AsyncMock(
        side_effect=[
            {"content": "WIN", "status": "completed", "exit_code": 0},  # hit 1
            {"content": "nope", "status": "completed", "exit_code": 0},  # miss
            {"content": "WIN", "status": "completed", "exit_code": 0},  # hit 2 -> proven
        ]
    )
    with patch("penthound.tools.executor.execute_tool", new=mock_execute):
        result = await verify_poc_script("bash poc.sh", _agent_state(), criterion)

    assert result["verified"] is True
    assert result["verification_status"] == "proven"
    assert result["verification_evidence"]["attempts_run"] == 3
    assert result["verification_evidence"]["hits"] == 2
    assert mock_execute.call_count == 3


@pytest.mark.asyncio
async def test_verify_poc_repeat_is_capped() -> None:
    """<repeat> above the hard cap is clamped so a runaway value can't outlast the
    verifier ceiling."""
    criterion = "<type>output_contains</type><expect>WIN</expect><repeat>999</repeat>"
    mock_execute = AsyncMock(
        return_value={"content": "nope", "status": "completed", "exit_code": 0}
    )
    with patch("penthound.tools.executor.execute_tool", new=mock_execute):
        result = await verify_poc_script("bash poc.sh", _agent_state(), criterion)

    assert result["verification_evidence"]["attempts_run"] == _MAX_VERIFY_REPEAT
    assert mock_execute.call_count == _MAX_VERIFY_REPEAT


@pytest.mark.asyncio
async def test_verify_poc_script_sync_inside_running_loop() -> None:
    """Regression: ``create_vulnerability_report`` is a sync tool the agent runs
    *inside* the scan's running event loop, so the sync wrapper must not call
    ``asyncio.run()`` on the current loop. Before the fix this raised
    'asyncio.run() cannot be called from a running event loop', which aborted the
    report before ``add_vulnerability_report`` ran — so no finding was ever stored.
    """
    # This test body executes inside a running loop (pytest.mark.asyncio).
    # agent_state=None makes verification skip without needing a sandbox.
    result = verify_poc_script_sync("curl https://example.com", None)

    assert result["verified"] is False
    assert result["verification_evidence"]["reason"] == "sandbox_unavailable"


def test_verify_poc_script_sync_wrapper() -> None:
    with patch(
        "penthound.tools.reporting.poc_verifier.verify_poc_script",
        new=AsyncMock(
            return_value={
                "verified": False,
                "verification_evidence": {"status": "skipped", "reason": "sandbox_unavailable"},
            }
        ),
    ):
        result = verify_poc_script_sync("curl https://example.com", None)

    assert result["verified"] is False


@pytest.mark.asyncio
async def test_create_vulnerability_report_attaches_verification() -> None:
    from penthound.telemetry.tracer import Tracer, set_global_tracer
    from penthound.tools.reporting.reporting_actions import create_vulnerability_report

    tracer = Tracer("poc-verify-run")
    set_global_tracer(tracer)

    cvss = (
        "<attack_vector>N</attack_vector>"
        "<attack_complexity>L</attack_complexity>"
        "<privileges_required>N</privileges_required>"
        "<user_interaction>N</user_interaction>"
        "<scope>U</scope>"
        "<confidentiality>H</confidentiality>"
        "<integrity>H</integrity>"
        "<availability>N</availability>"
    )

    with (
        patch("penthound.llm.dedupe.check_duplicate", return_value={"is_duplicate": False}),
        patch(
            "penthound.tools.reporting.poc_verifier.verify_poc_script_sync",
            return_value={
                "verified": True,
                "verification_status": "proven",
                "verification_evidence": {
                    "executor": "terminal_execute",
                    "stdout": "PENTHOUND-PROVEN ok",
                    "stderr": "",
                    "exit_code": 0,
                    "status": "completed",
                    "verification_status": "proven",
                    "criterion_type": "output_contains",
                },
            },
        ),
        patch("penthound.integrations.defectdojo.push_finding"),
    ):
        result = create_vulnerability_report(
            title="Test finding",
            description="Desc",
            impact="Impact",
            target="https://example.com",
            technical_analysis="Analysis",
            poc_description="PoC",
            poc_script_code="echo PENTHOUND-PROVEN ok",
            remediation_steps="Fix it",
            cvss_breakdown=cvss,
            success_criterion="<type>output_contains</type><expect>PENTHOUND-PROVEN</expect>",
            agent_state=_agent_state(),
        )

    assert result["success"] is True
    assert result["verified"] is True
    assert result["verification_status"] == "proven"
    report = tracer.vulnerability_reports[0]
    assert report["verified"] is True
    assert report["verification_evidence"]["exit_code"] == 0
    assert report["verification_evidence"]["verification_status"] == "proven"


@pytest.mark.asyncio
async def test_create_vulnerability_report_demotes_refuted() -> None:
    """A finding whose success_criterion did not fire is persisted but demoted to
    refuted, with a warning telling the agent it is unproven — never silently
    dropped, never presented as confirmed."""
    from penthound.telemetry.tracer import Tracer, set_global_tracer
    from penthound.tools.reporting.reporting_actions import create_vulnerability_report

    tracer = Tracer("poc-refuted-run")
    set_global_tracer(tracer)

    cvss = (
        "<attack_vector>N</attack_vector>"
        "<attack_complexity>L</attack_complexity>"
        "<privileges_required>N</privileges_required>"
        "<user_interaction>N</user_interaction>"
        "<scope>U</scope>"
        "<confidentiality>H</confidentiality>"
        "<integrity>H</integrity>"
        "<availability>N</availability>"
    )

    with (
        patch("penthound.llm.dedupe.check_duplicate", return_value={"is_duplicate": False}),
        patch(
            "penthound.tools.reporting.poc_verifier.verify_poc_script_sync",
            return_value={
                "verified": False,
                "verification_status": "refuted",
                "verification_evidence": {
                    "status": "completed",
                    "verification_status": "refuted",
                    "criterion_type": "output_contains",
                    "criterion_detail": "expected marker not found in PoC output: 'PROOF'",
                },
            },
        ),
        patch("penthound.integrations.defectdojo.push_finding"),
    ):
        result = create_vulnerability_report(
            title="Refuted finding",
            description="Desc",
            impact="Impact",
            target="https://example.com",
            technical_analysis="Analysis",
            poc_description="PoC",
            poc_script_code="echo nope",
            remediation_steps="Fix it",
            cvss_breakdown=cvss,
            success_criterion="<type>output_contains</type><expect>PROOF</expect>",
            agent_state=_agent_state(),
        )

    assert result["success"] is True  # recorded, not dropped
    assert result["verified"] is False
    assert result["verification_status"] == "refuted"
    assert result["warning"] == "verification_refuted"
    # still persisted so a human can review
    assert tracer.vulnerability_reports[0]["title"] == "Refuted finding"
    assert tracer.vulnerability_reports[0]["verified"] is False
