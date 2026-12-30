import contextlib
import logging
import re
from pathlib import PurePosixPath
from typing import Any

from penthound.tools.registry import register_tool


logger = logging.getLogger(__name__)


_CVSS_FIELDS = (
    "attack_vector",
    "attack_complexity",
    "privileges_required",
    "user_interaction",
    "scope",
    "confidentiality",
    "integrity",
    "availability",
)


def parse_cvss_xml(xml_str: str) -> dict[str, str] | None:
    if not xml_str or not xml_str.strip():
        return None
    result = {}
    for field in _CVSS_FIELDS:
        match = re.search(rf"<{field}>(.*?)</{field}>", xml_str, re.DOTALL)
        if match:
            result[field] = match.group(1).strip()
    return result if result else None


def parse_code_locations_xml(xml_str: str) -> list[dict[str, Any]] | None:
    if not xml_str or not xml_str.strip():
        return None
    locations = []
    for loc_match in re.finditer(r"<location>(.*?)</location>", xml_str, re.DOTALL):
        loc: dict[str, Any] = {}
        loc_content = loc_match.group(1)
        for field in (
            "file",
            "start_line",
            "end_line",
            "snippet",
            "label",
            "fix_before",
            "fix_after",
        ):
            field_match = re.search(rf"<{field}>(.*?)</{field}>", loc_content, re.DOTALL)
            if field_match:
                raw = field_match.group(1)
                value = (
                    raw.strip("\n")
                    if field in ("snippet", "fix_before", "fix_after")
                    else raw.strip()
                )
                if field in ("start_line", "end_line"):
                    with contextlib.suppress(ValueError, TypeError):
                        loc[field] = int(value)
                elif value:
                    loc[field] = value
        if loc.get("file") and loc.get("start_line") is not None:
            locations.append(loc)
    return locations if locations else None


def _validate_file_path(path: str) -> str | None:
    if not path or not path.strip():
        return "file path cannot be empty"
    p = PurePosixPath(path)
    if p.is_absolute():
        return f"file path must be relative, got absolute: '{path}'"
    if ".." in p.parts:
        return f"file path must not contain '..': '{path}'"
    return None


def _validate_code_locations(locations: list[dict[str, Any]]) -> list[str]:
    errors = []
    for i, loc in enumerate(locations):
        path_err = _validate_file_path(loc.get("file", ""))
        if path_err:
            errors.append(f"code_locations[{i}]: {path_err}")
        start = loc.get("start_line")
        if not isinstance(start, int) or start < 1:
            errors.append(f"code_locations[{i}]: start_line must be a positive integer")
        end = loc.get("end_line")
        if end is None:
            errors.append(f"code_locations[{i}]: end_line is required")
        elif not isinstance(end, int) or end < 1:
            errors.append(f"code_locations[{i}]: end_line must be a positive integer")
        elif isinstance(start, int) and end < start:
            errors.append(f"code_locations[{i}]: end_line ({end}) must be >= start_line ({start})")
    return errors


def _extract_cve(cve: str) -> str:
    match = re.search(r"CVE-\d{4}-\d{4,}", cve)
    return match.group(0) if match else cve.strip()


def _validate_cve(cve: str) -> str | None:
    if not re.match(r"^CVE-\d{4}-\d{4,}$", cve):
        return f"invalid CVE format: '{cve}' (expected 'CVE-YYYY-NNNNN')"
    return None


def _extract_cwe(cwe: str) -> str:
    match = re.search(r"CWE-\d+", cwe)
    return match.group(0) if match else cwe.strip()


def _validate_cwe(cwe: str) -> str | None:
    if not re.match(r"^CWE-\d+$", cwe):
        return f"invalid CWE format: '{cwe}' (expected 'CWE-NNN')"
    return None


def calculate_cvss_and_severity(
    attack_vector: str,
    attack_complexity: str,
    privileges_required: str,
    user_interaction: str,
    scope: str,
    confidentiality: str,
    integrity: str,
    availability: str,
) -> tuple[float, str, str]:
    try:
        from cvss import CVSS3

        vector = (
            f"CVSS:3.1/AV:{attack_vector}/AC:{attack_complexity}/"
            f"PR:{privileges_required}/UI:{user_interaction}/S:{scope}/"
            f"C:{confidentiality}/I:{integrity}/A:{availability}"
        )

        c = CVSS3(vector)
        scores = c.scores()
        severities = c.severities()

        base_score = scores[0]
        base_severity = severities[0]

        severity = base_severity.lower()

    except Exception:
        import logging

        logging.exception("Failed to calculate CVSS")
        return 7.5, "high", ""
    else:
        return base_score, severity, vector


def _validate_required_fields(**kwargs: str | None) -> list[str]:
    validation_errors: list[str] = []

    required_fields = {
        "title": "Title cannot be empty",
        "description": "Description cannot be empty",
        "impact": "Impact cannot be empty",
        "target": "Target cannot be empty",
        "technical_analysis": "Technical analysis cannot be empty",
        "poc_description": "PoC description cannot be empty",
        "poc_script_code": "PoC script/code is REQUIRED - provide the actual exploit/payload",
        "remediation_steps": "Remediation steps cannot be empty",
    }

    for field_name, error_msg in required_fields.items():
        value = kwargs.get(field_name)
        if not value or not str(value).strip():
            validation_errors.append(error_msg)

    return validation_errors


def _validate_cvss_parameters(**kwargs: str) -> list[str]:
    validation_errors: list[str] = []

    cvss_validations = {
        "attack_vector": ["N", "A", "L", "P"],
        "attack_complexity": ["L", "H"],
        "privileges_required": ["N", "L", "H"],
        "user_interaction": ["N", "R"],
        "scope": ["U", "C"],
        "confidentiality": ["N", "L", "H"],
        "integrity": ["N", "L", "H"],
        "availability": ["N", "L", "H"],
    }

    for param_name, valid_values in cvss_validations.items():
        value = kwargs.get(param_name)
        if value not in valid_values:
            validation_errors.append(
                f"Invalid {param_name}: {value}. Must be one of: {valid_values}"
            )

    return validation_errors


@register_tool(sandbox_execution=False)
def create_vulnerability_report(  # noqa: PLR0912, PLR0915
    title: str,
    description: str,
    impact: str,
    target: str,
    technical_analysis: str,
    poc_description: str,
    poc_script_code: str,
    remediation_steps: str,
    cvss_breakdown: str,
    endpoint: str | None = None,
    method: str | None = None,
    cve: str | None = None,
    cwe: str | None = None,
    code_locations: str | None = None,
    success_criterion: str | None = None,
    control_script_code: str | None = None,
    capabilities_gained: str | None = None,
    preconditions: str | None = None,
    agent_state: Any = None,
) -> dict[str, Any]:
    validation_errors = _validate_required_fields(
        title=title,
        description=description,
        impact=impact,
        target=target,
        technical_analysis=technical_analysis,
        poc_description=poc_description,
        poc_script_code=poc_script_code,
        remediation_steps=remediation_steps,
    )

    parsed_cvss = parse_cvss_xml(cvss_breakdown)
    if not parsed_cvss:
        validation_errors.append("cvss: could not parse CVSS breakdown XML")
    else:
        validation_errors.extend(_validate_cvss_parameters(**parsed_cvss))

    parsed_locations = parse_code_locations_xml(code_locations) if code_locations else None

    if parsed_locations:
        validation_errors.extend(_validate_code_locations(parsed_locations))
    if cve:
        cve = _extract_cve(cve)
        cve_err = _validate_cve(cve)
        if cve_err:
            validation_errors.append(cve_err)
    if cwe:
        cwe = _extract_cwe(cwe)
        cwe_err = _validate_cwe(cwe)
        if cwe_err:
            validation_errors.append(cwe_err)

    if validation_errors:
        return {"success": False, "message": "Validation failed", "errors": validation_errors}

    assert parsed_cvss is not None
    cvss_score, severity, cvss_vector = calculate_cvss_and_severity(**parsed_cvss)

    try:
        from penthound.telemetry.tracer import get_global_tracer

        tracer = get_global_tracer()
        if tracer:
            from penthound.llm.dedupe import check_duplicate

            existing_reports = tracer.get_existing_vulnerabilities()

            candidate = {
                "title": title,
                "description": description,
                "impact": impact,
                "target": target,
                "technical_analysis": technical_analysis,
                "poc_description": poc_description,
                "poc_script_code": poc_script_code,
                "endpoint": endpoint,
                "method": method,
            }

            dedupe_result = check_duplicate(candidate, existing_reports)

            if dedupe_result.get("is_duplicate"):
                duplicate_id = dedupe_result.get("duplicate_id", "")

                duplicate_title = ""
                for report in existing_reports:
                    if report.get("id") == duplicate_id:
                        duplicate_title = report.get("title", "Unknown")
                        break

                return {
                    "success": False,
                    "message": (
                        f"Potential duplicate of '{duplicate_title}' "
                        f"(id={duplicate_id[:8]}...). Do not re-report the same vulnerability."
                    ),
                    "duplicate_of": duplicate_id,
                    "duplicate_title": duplicate_title,
                    "confidence": dedupe_result.get("confidence", 0.0),
                    "reason": dedupe_result.get("reason", ""),
                }

            from penthound.tools.reporting.attack_graph import parse_capability_list
            from penthound.tools.reporting.judge import judge_proof
            from penthound.tools.reporting.poc_verifier import (
                detect_poc_kind,
                verify_poc_script_sync,
            )
            from penthound.tools.reporting.proof import build_proof_certificate

            # Verification is best-effort: a verifier failure must NEVER drop a
            # real finding. On error, record it as unverified and still persist.
            try:
                verification = verify_poc_script_sync(
                    poc_script_code,
                    agent_state,
                    success_criterion=success_criterion,
                    control_script_code=control_script_code,
                )
            except Exception:  # noqa: BLE001
                logger.warning(
                    "PoC verification failed; reporting finding as unverified", exc_info=True
                )
                verification = {
                    "verified": False,
                    "verification_status": "unverified",
                    "verification_evidence": {
                        "status": "error",
                        "reason": "verifier_exception",
                        "verification_status": "unverified",
                    },
                }

            evidence = verification.get("verification_evidence") or {}
            verification_status = verification.get("verification_status") or evidence.get(
                "verification_status", "unverified"
            )

            # The judge gate independently re-evaluates the criterion from the
            # captured evidence; only accepted proofs are marked verified and
            # admitted to the attack graph.
            judge = judge_proof(
                verification_status=verification_status,
                verification_evidence=evidence,
                poc_script_code=poc_script_code,
                success_criterion=success_criterion,
                control_script_code=control_script_code,
            )
            proof_certificate = build_proof_certificate(
                verification_status=verification_status,
                verification_evidence=evidence,
                poc_script_code=poc_script_code,
                success_criterion=success_criterion,
                control_script_code=control_script_code,
                poc_kind=detect_poc_kind(poc_script_code),
            ).model_dump()
            verified = bool(verification.get("verified", False)) and judge.accepted
            judge_checks = [c.model_dump() for c in judge.checks]

            report_id = tracer.add_vulnerability_report(
                title=title,
                description=description,
                severity=severity,
                impact=impact,
                target=target,
                technical_analysis=technical_analysis,
                poc_description=poc_description,
                poc_script_code=poc_script_code,
                remediation_steps=remediation_steps,
                cvss=cvss_score,
                cvss_breakdown=parsed_cvss,
                endpoint=endpoint,
                method=method,
                cve=cve,
                cwe=cwe,
                code_locations=parsed_locations,
                verified=verified,
                verification_evidence=verification.get("verification_evidence"),
                proof_status=verification_status,
                judge_verdict=judge.verdict,
                judge_reasons=judge.reasons,
                judge_checks=judge_checks,
                proof_certificate=proof_certificate,
                proof_certificate_id=str(proof_certificate["certificate_id"]),
                preconditions=parse_capability_list(preconditions),
                capabilities_gained=parse_capability_list(capabilities_gained),
            )

            response: dict[str, Any] = {
                "success": True,
                "message": f"Vulnerability report '{title}' created successfully",
                "report_id": report_id,
                "severity": severity,
                "cvss_score": cvss_score,
                "verified": verified,
                "verification_status": verification_status,
                "verification_evidence": verification.get("verification_evidence"),
                "judge_verdict": judge.verdict,
                "judge_accepted": judge.accepted,
                "judge_confidence": judge.confidence,
                "judge_reasons": judge.reasons,
                "judge_checks": judge_checks,
                "required_actions": judge.required_actions,
                "proof_certificate_id": proof_certificate["certificate_id"],
            }
            # A finding whose own success_criterion did NOT fire is a strong
            # false-positive signal. It is persisted (never silently dropped) but
            # demoted, and the agent is told so it can strengthen the PoC/criterion
            # or retract rather than presenting an unproven finding as confirmed.
            if verification_status == "refuted":
                response["message"] = (
                    f"Vulnerability report '{title}' was recorded but its proof was NOT "
                    "confirmed: the PoC ran yet the declared success_criterion did not fire "
                    f"({evidence.get('criterion_detail', 'oracle did not fire')}). Treat this as "
                    "UNPROVEN — strengthen the PoC so the criterion fires, or do not present it "
                    "as a confirmed vulnerability."
                )
                response["warning"] = "verification_refuted"
            elif judge.verdict == "needs_evidence":
                response["message"] = (
                    f"Vulnerability report '{title}' was recorded, but the judge gate needs "
                    "more evidence before it is accepted as proven: "
                    f"{'; '.join(judge.reasons or judge.required_actions)}. Treat this as "
                    "UNPROVEN — fix the proof and re-report if the issue is real."
                )
                response["warning"] = "judge_needs_evidence"
            return response

        # No tracer in this execution context: fail LOUD. Returning success here
        # would make the agent believe the finding was recorded when it was not.
        logger.error("Current tracer not available - vulnerability report NOT stored")
        return {
            "success": False,
            "message": "Vulnerability report NOT persisted - tracer unavailable",
            "warning": "Report could not be persisted - tracer unavailable",
        }

    except (ImportError, AttributeError) as e:
        return {"success": False, "message": f"Failed to create vulnerability report: {e!s}"}


_SEVERITY_BANDS = frozenset({"critical", "high", "medium", "low", "info"})

# Categories of auth-gated, state-changing actions worth racing (see the
# race_conditions skill). Anything unrecognized normalizes to "other".
_RACE_CATEGORIES = frozenset(
    {
        "otp",
        "reset",
        "mfa",
        "revocation",
        "session",
        "token_rotation",
        "seat",
        "entitlement",
        "approval",
        "coupon",
        "quota",
        "payment",
        "other",
    }
)
_RACE_PRIORITY_RANK = {"high": 3, "medium": 2, "low": 1}


def parse_race_candidates_xml(xml_str: str) -> list[dict[str, Any]] | None:
    """Parse a nested ``<candidate>`` list of auth-race triage endpoints.

    Each candidate carries an ``endpoint`` (required), ``method``, ``category``,
    ``priority`` (high|medium|low), a ``probed`` boolean, and an optional short
    ``result`` note. Unknown categories/priorities normalize to sensible defaults
    so a malformed field never drops the candidate.
    """
    if not xml_str or not xml_str.strip():
        return None
    candidates: list[dict[str, Any]] = []
    for match in re.finditer(r"<candidate>(.*?)</candidate>", xml_str, re.DOTALL):
        block = match.group(1)
        cand: dict[str, Any] = {}
        for field in ("endpoint", "method", "category", "priority", "probed", "result"):
            field_match = re.search(rf"<{field}>(.*?)</{field}>", block, re.DOTALL)
            if field_match:
                cand[field] = field_match.group(1).strip()
        if not cand.get("endpoint"):
            continue
        cand["method"] = (cand.get("method") or "").upper() or "POST"
        category = (cand.get("category") or "other").lower()
        cand["category"] = category if category in _RACE_CATEGORIES else "other"
        priority = (cand.get("priority") or "medium").lower()
        cand["priority"] = priority if priority in _RACE_PRIORITY_RANK else "medium"
        cand["probed"] = str(cand.get("probed") or "").strip().lower() in ("1", "true", "yes", "y")
        candidates.append(cand)
    return candidates or None


@register_tool(sandbox_execution=False)
def record_race_triage(
    candidates: str,
    summary: str | None = None,
    agent_state: Any = None,
) -> dict[str, Any]:
    """Record the race-condition triage for this target: the enumerated auth-gated,
    state-changing endpoints (ranked high→low), which ones were probed for a race,
    and the resulting coverage ratio.

    This makes race-testing coverage measurable (probed / enumerated) and surfaces
    the highest-value endpoints (OTP, reset, revocation, ...) that have not yet been
    probed, so they are tested first. Best-effort: bad input returns a clear error
    and never crashes the scan loop.
    """
    parsed = parse_race_candidates_xml(candidates)
    if not parsed:
        return {
            "success": False,
            "message": "record_race_triage needs at least one <candidate> with an <endpoint>",
        }

    # Rank highest-value first so the persisted order reflects probe priority.
    parsed.sort(key=lambda c: _RACE_PRIORITY_RANK.get(c["priority"], 0), reverse=True)
    enumerated = len(parsed)
    probed = sum(1 for c in parsed if c["probed"])
    coverage = round(probed / enumerated, 3) if enumerated else 0.0
    unprobed_high = [
        {"endpoint": c["endpoint"], "method": c["method"], "category": c["category"]}
        for c in parsed
        if c["priority"] == "high" and not c["probed"]
    ]

    try:
        from penthound.telemetry.tracer import get_global_tracer

        tracer = get_global_tracer()
        if not tracer:
            return {"success": False, "message": "Race triage NOT recorded - tracer unavailable"}

        triage_id = f"race-triage-{len(tracer.race_triage) + 1:04d}"
        triage = {
            "triage_id": triage_id,
            "scan_id": getattr(agent_state, "scan_id", None),
            "summary": (summary or "").strip(),
            "enumerated": enumerated,
            "probed": probed,
            "coverage": coverage,
            "unprobed_high_priority": unprobed_high,
            "candidates": parsed,
        }
        tracer.record_race_triage(triage)

        message = (
            f"Recorded race triage {triage_id}: {probed}/{enumerated} endpoints probed "
            f"(coverage {coverage:.0%})."
        )
        if unprobed_high:
            eps = ", ".join(f"{c['method']} {c['endpoint']}" for c in unprobed_high)
            message += f" HIGH-PRIORITY endpoints not yet probed — test these next: {eps}"
        return {
            "success": True,
            "message": message,
            "triage_id": triage_id,
            "coverage": coverage,
            "enumerated": enumerated,
            "probed": probed,
            "unprobed_high_priority": unprobed_high,
        }
    except (ImportError, AttributeError) as e:
        return {"success": False, "message": f"Failed to record race triage: {e!s}"}


@register_tool(sandbox_execution=False)
def report_attack_chain(
    name: str,
    objective: str,
    finding_ids: str,
    capability_gained: str | None = None,
    agent_state: Any = None,
) -> dict[str, Any]:
    """Link >=2 judge-accepted findings into a multi-step exploit chain with severity uplift.

    ``finding_ids`` is a comma-separated list of ids from prior create_vulnerability_report
    calls, in execution order. Every step must have passed the judge gate (proof proven);
    declared capability preconditions must be satisfied by prior steps. Best-effort: bad
    input returns a clear error, never crashes the scan loop.
    """
    ids = [i.strip() for i in (finding_ids or "").split(",") if i.strip()]
    if len(ids) < 2:
        return {"success": False, "message": "report_attack_chain needs >=2 finding_ids (a chain)"}
    if not (name and name.strip()):
        return {"success": False, "message": "report_attack_chain requires a name"}

    try:
        from penthound.telemetry.tracer import get_global_tracer

        tracer = get_global_tracer()
        if not tracer:
            return {"success": False, "message": "Attack chain NOT recorded - tracer unavailable"}

        from penthound.tools.reporting.attack_chain import ExploitNode, build_attack_chain
        from penthound.tools.reporting.attack_graph import (
            action_from_report,
            parse_capability_list,
            validate_chain_sequence,
        )
        from penthound.tools.reporting.judge import judge_chain_findings

        by_id = {r.get("id"): r for r in tracer.get_existing_vulnerabilities()}
        missing = [i for i in ids if i not in by_id]
        if missing:
            return {
                "success": False,
                "message": f"unknown finding ids (report them first): {', '.join(missing)}",
            }

        reports = [by_id[i] for i in ids]
        actions = [action_from_report(r) for r in reports]
        caps = parse_capability_list(capability_gained)
        if caps and actions:
            actions[-1].effects = parse_capability_list(actions[-1].effects + caps)

        graph = tracer.get_attack_graph_model()
        capability_problems = validate_chain_sequence(actions, initial_facts=graph.initial_facts)
        chain_judge = judge_chain_findings(reports, capability_problems)
        chain_judge_checks = [c.model_dump() for c in chain_judge.checks]
        if not chain_judge.accepted:
            return {
                "success": False,
                "message": "Attack chain rejected by judge gate: "
                + "; ".join(chain_judge.reasons or chain_judge.required_actions),
                "judge_verdict": chain_judge.verdict,
                "judge_reasons": chain_judge.reasons,
                "judge_checks": chain_judge_checks,
                "required_actions": chain_judge.required_actions,
            }

        nodes: list[ExploitNode] = []
        for action, i in zip(actions, ids, strict=True):
            r = by_id[i]
            sev = str(r.get("severity") or "info").lower().strip()
            nodes.append(
                ExploitNode(
                    id=i,
                    title=str(r.get("title") or ""),
                    severity=sev if sev in _SEVERITY_BANDS else "info",  # type: ignore[arg-type]
                    cwe=r.get("cwe"),
                    stable_id=r.get("stable_id"),
                    preconditions=list(action.preconditions),
                    capability_gained=list(action.effects),
                )
            )

        chain_id = f"chain-{len(tracer.exploit_chains) + 1:04d}"
        chain = build_attack_chain(
            chain_id,
            name.strip(),
            (objective or "").strip(),
            nodes,
            scan_id=getattr(agent_state, "scan_id", None),
        )
        chain_dump = chain.model_dump()
        chain_dump["judge_verdict"] = chain_judge.verdict
        chain_dump["judge_checks"] = chain_judge_checks
        chain_dump["judge_reasons"] = chain_judge.reasons
        chain_dump["capabilities_gained"] = (
            list(actions[-1].effects) if actions else []
        )
        tracer.record_attack_chain(chain_dump)
        return {
            "success": True,
            "message": (
                f"Recorded attack chain {chain_id}: {len(ids)} steps, severity "
                f"{chain.base_severity} -> {chain.chain_severity} ({chain.uplift_justification})"
            ),
            "chain": chain_dump,
            "judge_verdict": chain_judge.verdict,
            "judge_checks": chain_judge_checks,
        }
    except (ImportError, AttributeError) as e:
        return {"success": False, "message": f"Failed to record attack chain: {e!s}"}


@register_tool(sandbox_execution=False)
def query_attack_graph(
    action: str = "summary",
    goal_capabilities: str | None = None,
    start_facts: str | None = None,
    max_depth: int = 5,
    agent_state: Any = None,
) -> dict[str, Any]:
    """Query the scan's proof-backed attack graph.

    The graph contains only judge-accepted findings as actions with declared
    preconditions/effects plus recorded chains. Use ``summary`` to see what
    capabilities are confirmed/reachable and which preconditions are unmet; use
    ``find_paths`` with comma-separated goal capabilities (e.g. ``code_execution``)
    to see whether the confirmed findings already form a path to that goal.
    """
    try:
        from penthound.telemetry.tracer import get_global_tracer

        tracer = get_global_tracer()
        if not tracer:
            return {"success": False, "message": "Attack graph unavailable - tracer unavailable"}

        from penthound.tools.reporting.attack_graph import parse_capability_list

        graph = tracer.get_attack_graph_model()
        requested = str(action or "summary").strip().lower()
        if requested == "summary":
            return {"success": True, "action": "summary", **graph.summary()}
        if requested == "find_paths":
            goals = parse_capability_list(goal_capabilities)
            if not goals:
                return {
                    "success": False,
                    "message": "find_paths requires goal_capabilities (comma-separated)",
                }
            start = parse_capability_list(start_facts) if start_facts else None
            paths = graph.find_paths(goals, start_facts=start, max_depth=max_depth or 5)
            return {
                "success": True,
                "action": "find_paths",
                "goal_capabilities": goals,
                "start_facts": start if start is not None else list(graph.initial_facts),
                "paths": paths,
                "reachable_capabilities": sorted(graph.reachable_facts(start)),
            }
        return {
            "success": False,
            "message": f"unknown attack graph action {requested!r}; use 'summary' or 'find_paths'",
        }
    except (ImportError, AttributeError) as e:
        return {"success": False, "message": f"Failed to query attack graph: {e!s}"}
