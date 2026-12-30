from typing import Any

from penthound.tools.registry import register_tool


_VALID_STATUSES = frozenset({"confirmed", "fixed", "not_reproducible", "partial"})


@register_tool(sandbox_execution=False)
def validate_prior_finding(
    prior_finding_id: str,
    status: str,
    validation_notes: str,
    evidence: str | None = None,
    agent_state: Any = None,
) -> dict[str, Any]:
    """Record validation outcome for a finding from the parent rerun scan."""
    normalized_status = status.strip().lower()
    if normalized_status not in _VALID_STATUSES:
        return {
            "success": False,
            "message": (
                f"Invalid status '{status}'. "
                f"Use one of: {', '.join(sorted(_VALID_STATUSES))}"
            ),
        }

    if not validation_notes or not validation_notes.strip():
        return {"success": False, "message": "validation_notes is required"}

    try:
        from penthound.telemetry.tracer import get_global_tracer

        tracer = get_global_tracer()
        if not tracer:
            return {"success": False, "message": "Tracer not available"}

        if not tracer.prior_findings_snapshot:
            return {
                "success": False,
                "message": "This scan is not a rerun with prior findings",
            }

        record = tracer.record_prior_validation(
            prior_finding_id=prior_finding_id,
            status=normalized_status,
            validation_notes=validation_notes,
            evidence=evidence,
        )
        remaining = tracer.get_unvalidated_prior_finding_ids()
        return {
            "success": True,
            "validation": record,
            "remaining_unvalidated": remaining,
            "remaining_count": len(remaining),
        }
    except ValueError as e:
        return {"success": False, "message": str(e)}
    except (ImportError, AttributeError) as e:
        return {"success": False, "message": f"Failed to validate prior finding: {e!s}"}
