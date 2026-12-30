"""Independent, deterministic judge gate for Penthound findings.

The verifier runs the PoC and evaluates the declared ``success_criterion``.
The judge is a second, independent gate that re-evaluates the criterion from
the captured evidence (never trusting the ``verified`` boolean or the reported
verdict alone), verifies the run actually completed, and decides whether a
finding is admitted to the proof-backed attack graph.

Verdicts:

- ``accepted``       — evidence independently reproduces a ``proven`` criterion
                       and all integrity checks pass.
- ``rejected``       — the criterion ran and was ``refuted`` (the proof does not
                       hold); record it for audit but never count it as confirmed.
- ``needs_evidence`` — cannot decide: missing criterion, incomplete execution,
                       skipped verifier, or inconsistent evidence.

Pure: no I/O, no LLM calls — the same evidence always yields the same verdict.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from penthound.tools.reporting.poc_verifier import (
    CRITERION_TYPES,
    coerce_criterion,
    evaluate_success_criterion,
)
from penthound.tools.reporting.proof import JudgeVerdict


class JudgeCheck(BaseModel):
    """One deterministic gate check."""

    name: str
    passed: bool
    detail: str = ""


class JudgeResult(BaseModel):
    """Outcome of the independent judge gate."""

    verdict: JudgeVerdict
    accepted: bool
    confidence: float
    checks: list[JudgeCheck] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    required_actions: list[str] = Field(default_factory=list)
    criterion_type: str | None = None


_CONFIDENCE: dict[JudgeVerdict, float] = {
    "accepted": 1.0,
    "needs_evidence": 0.25,
    "rejected": 0.0,
}


def _control_evidence_from_flat(evidence: dict[str, Any]) -> dict[str, Any] | None:
    """Reconstruct the separate control run evidence saved alongside the attack run.

    ``verify_poc_script`` records ``control_stdout`` / ``control_exit_code`` on the
    attack evidence when ``control_script_code`` was supplied. Rebuilding a control
    evidence dict lets the judge replay control-aware criteria (differential,
    time_delta, race_divergence) exactly as the verifier evaluated them.
    """
    if "control_stdout" not in evidence and "control_exit_code" not in evidence:
        return None
    return {
        "stdout": evidence.get("control_stdout") or "",
        "stderr": "",
        "exit_code": evidence.get("control_exit_code"),
        "status": "completed",
    }


def judge_proof(
    *,
    verification_status: str | None,
    verification_evidence: dict[str, Any] | None,
    poc_script_code: str | None,
    success_criterion: str | dict[str, Any] | None,
    control_script_code: str | None = None,
) -> JudgeResult:
    """Independently judge a PoC proof from captured evidence."""
    evidence = dict(verification_evidence or {})
    reported = str(
        verification_status or evidence.get("verification_status") or "unverified"
    ).strip().lower()
    if reported not in ("proven", "refuted", "unverified"):
        reported = "unverified"

    criterion = coerce_criterion(success_criterion)
    ctype = str((criterion or {}).get("type") or "").strip().lower() or None

    checks: list[JudgeCheck] = []

    has_poc = bool((poc_script_code or "").strip())
    checks.append(
        JudgeCheck(
            name="poc_present",
            passed=has_poc,
            detail="poc_script_code is present" if has_poc else "poc_script_code is empty",
        )
    )

    has_criterion = criterion is not None and ctype in CRITERION_TYPES
    if criterion is not None and ctype not in CRITERION_TYPES:
        criterion_detail = f"unknown success_criterion type: {ctype!r}"
    elif has_criterion:
        criterion_detail = f"success_criterion declared ({ctype})"
    else:
        criterion_detail = "no machine-checkable success_criterion declared"
    checks.append(
        JudgeCheck(name="criterion_declared", passed=has_criterion, detail=criterion_detail)
    )

    exec_status = str(evidence.get("status") or "").strip().lower()
    completed = exec_status == "completed"
    checks.append(
        JudgeCheck(
            name="execution_completed",
            passed=completed,
            detail=f"PoC execution status: {exec_status or 'missing'}",
        )
    )

    # Independently re-evaluate the criterion from the evidence rather than trusting
    # the verifier's reported verdict.
    oracle_status, oracle_detail = "unverified", "criterion not evaluable"
    if criterion is not None and ctype in CRITERION_TYPES:
        oracle_status, oracle_detail = evaluate_success_criterion(
            criterion, evidence, _control_evidence_from_flat(evidence)
        )
    oracle_proven = oracle_status == "proven"
    checks.append(
        JudgeCheck(
            name="oracle_proven",
            passed=oracle_proven,
            detail=f"independent replay: {oracle_status}: {oracle_detail}",
        )
    )

    consistent = oracle_status == reported
    checks.append(
        JudgeCheck(
            name="verdict_consistent",
            passed=consistent,
            detail=f"reported={reported}, independent_replay={oracle_status}",
        )
    )

    if ctype == "differential":
        has_control = (
            _control_evidence_from_flat(evidence) is not None
            or bool((control_script_code or "").strip())
        )
        checks.append(
            JudgeCheck(
                name="control_present",
                passed=has_control,
                detail=(
                    "control run recorded"
                    if has_control
                    else "differential criterion requires a benign control run"
                ),
            )
        )

    reasons: list[str] = []
    for check in checks:
        if not check.passed:
            reasons.append(f"{check.name}: {check.detail}")

    failed = not all(check.passed for check in checks)
    if reported == "refuted" or (completed and has_criterion and oracle_status == "refuted"):
        verdict: JudgeVerdict = "rejected"
    elif not failed and reported == "proven":
        verdict = "accepted"
    else:
        verdict = "needs_evidence"

    required: list[str] = []
    if verdict == "accepted":
        reasons = []
    elif verdict == "rejected":
        if not reasons:
            reasons.append(f"proof refuted: {oracle_detail}")
        required.append(
            "Strengthen the PoC/criterion so the declared proof fires; do not present this as confirmed"
        )
    else:
        if reported == "proven" and not consistent:
            required.append(
                "Re-run verification: the captured evidence does not reproduce the reported proof"
            )
        if not has_poc:
            required.append("Provide the executable poc_script_code that reproduces the issue")
        if not has_criterion:
            required.append(
                "Declare a supported success_criterion (output_contains, output_absent, exit_code, "
                "time_delta, differential, race_divergence)"
            )
        if not completed:
            required.append(
                "Re-run the PoC so the harness captures a completed execution (no timeout/error)"
            )
        if any(check.name == "control_present" and not check.passed for check in checks):
            required.append("Supply control_script_code as a benign baseline for differential proof")
        if not required:
            required.append(
                "Supply a machine-checkable success_criterion whose proof fires on the "
                "captured evidence"
            )

    return JudgeResult(
        verdict=verdict,
        accepted=verdict == "accepted",
        confidence=_CONFIDENCE[verdict],
        checks=checks,
        reasons=reasons,
        required_actions=required,
        criterion_type=ctype,
    )


def is_finding_accepted(report: dict[str, Any]) -> bool:
    """Whether a finding passed the judge gate.

    Reports created before the judge gate existed have no ``judge_verdict``; fall
    back to their legacy ``verified`` flag so historical scans remain chainable.
    """
    verdict = report.get("judge_verdict")
    if verdict in ("accepted", "needs_evidence", "rejected"):
        return verdict == "accepted"
    return report.get("verified") is True


def judge_chain_findings(
    findings: list[dict[str, Any]],
    capability_problems: list[str] | None = None,
) -> JudgeResult:
    """Gate a multi-step exploit chain: every step must be judge-accepted and the
    declared capability preconditions must be satisfiable in execution order."""
    checks: list[JudgeCheck] = []
    reasons: list[str] = []
    for report in findings:
        rid = str(report.get("id") or "?")
        accepted = is_finding_accepted(report)
        verdict = report.get("judge_verdict") or ("accepted" if accepted else "needs_evidence")
        checks.append(
            JudgeCheck(
                name=f"finding:{rid}",
                passed=accepted,
                detail=f"judge_verdict={verdict}",
            )
        )
        if not accepted:
            reasons.append(
                f"finding:{rid}: not judge-accepted (judge_verdict={verdict}); unverified findings "
                "cannot be chained as confirmed steps"
            )

    problems = list(capability_problems or [])
    checks.append(
        JudgeCheck(
            name="capability_chain",
            passed=not problems,
            detail=(
                "capability preconditions satisfied"
                if not problems
                else "; ".join(problems)
            ),
        )
    )
    reasons.extend(problems)

    accepted_all = all(check.passed for check in checks)
    return JudgeResult(
        verdict="accepted" if accepted_all else "rejected",
        accepted=accepted_all,
        confidence=1.0 if accepted_all else 0.0,
        checks=checks,
        reasons=reasons,
        required_actions=(
            []
            if accepted_all
            else [
                "Every chain step must be a judge-accepted finding and each step's "
                "preconditions must be satisfied by the starting facts or prior steps' capabilities"
            ]
        ),
    )
