"""Re-model diff for Lymer (Phase 4): what changed between two threat-model
versions of the same system.

Pure and deterministic (unit-tested like the eval scorer), keyed on each threat's
``stable_id`` so a re-run's rewordings don't register as churn — only genuine
additions, removals, and severity shifts surface as "changes since last model".
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pydantic import BaseModel, Field

from lymer.engine import SEVERITY_RANK


if TYPE_CHECKING:
    from lymer.schemas import Threat, ThreatModelResult


class DiffThreat(BaseModel):
    stable_id: str
    title: str
    severity: str
    stride: str = ""
    component: str = ""


class SeverityChange(BaseModel):
    stable_id: str
    title: str
    from_severity: str
    to_severity: str
    direction: str  # "up" (more severe) | "down"


class ModelDiff(BaseModel):
    added: list[DiffThreat] = Field(default_factory=list)
    removed: list[DiffThreat] = Field(default_factory=list)
    severity_changed: list[SeverityChange] = Field(default_factory=list)
    unchanged: int = 0


def _as_diff_threat(t: Threat) -> DiffThreat:
    return DiffThreat(
        stable_id=t.stable_id,
        title=t.title,
        severity=t.severity,
        stride=t.stride,
        component=t.component,
    )


def _rank(sev: str) -> int:
    return SEVERITY_RANK.get(sev, 0)


def diff_models(old: ThreatModelResult, new: ThreatModelResult) -> ModelDiff:
    """Diff two versions of a system's threat model, keyed by threat stable_id.

    Threats present only in ``new`` are added; only in ``old`` are removed; present
    in both with a different computed severity are severity_changed. Lists are
    ordered most-severe first for a ready-to-read changelog."""
    old_by = {t.stable_id: t for t in old.threats if t.stable_id}
    new_by = {t.stable_id: t for t in new.threats if t.stable_id}

    added = [_as_diff_threat(t) for sid, t in new_by.items() if sid not in old_by]
    removed = [_as_diff_threat(t) for sid, t in old_by.items() if sid not in new_by]

    severity_changed: list[SeverityChange] = []
    unchanged = 0
    for sid, t in new_by.items():
        prev = old_by.get(sid)
        if prev is None:
            continue
        if prev.severity != t.severity:
            severity_changed.append(
                SeverityChange(
                    stable_id=sid,
                    title=t.title,
                    from_severity=prev.severity,
                    to_severity=t.severity,
                    direction="up" if _rank(t.severity) > _rank(prev.severity) else "down",
                )
            )
        else:
            unchanged += 1

    added.sort(key=lambda d: _rank(d.severity), reverse=True)
    removed.sort(key=lambda d: _rank(d.severity), reverse=True)
    severity_changed.sort(key=lambda c: _rank(c.to_severity), reverse=True)
    return ModelDiff(
        added=added, removed=removed, severity_changed=severity_changed, unchanged=unchanged
    )
