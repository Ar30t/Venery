"""Security posture score — a single 0-100 health number over the findings.

Higher is better. Findings are penalized by **severity** (a critical hurts far
more than a low) and by **status** (a confirmed risk weighs more than an
unvalidated prediction); resolved findings don't count. Penalty is mapped to a
score via exponential decay so it degrades smoothly and never goes negative.
"""

from __future__ import annotations

import math
from typing import TYPE_CHECKING

from pydantic import BaseModel, Field


if TYPE_CHECKING:
    from venery.models import Finding

# Statuses that no longer count against posture.
RESOLVED = {"fixed", "mitigated", "refuted"}
# A retired threat (no longer in the current model, pending human confirmation)
# also doesn't weigh against live posture.
INACTIVE = RESOLVED | {"retired-pending-review"}

SEVERITY_WEIGHT = {"critical": 25.0, "high": 10.0, "medium": 3.0, "low": 1.0, "info": 0.0}
STATUS_MULTIPLIER = {"confirmed": 1.0, "open": 0.7, "predicted": 0.4}
DECAY_SCALE = 50.0


class Posture(BaseModel):
    score: int = 100
    grade: str = "A"
    active_findings: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def compute_posture(findings: list[Finding]) -> Posture:
    active = [f for f in findings if f.status not in INACTIVE]
    by_severity = dict.fromkeys(SEVERITY_WEIGHT, 0)
    penalty = 0.0
    for f in active:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        penalty += SEVERITY_WEIGHT.get(f.severity, 1.0) * STATUS_MULTIPLIER.get(f.status, 0.7)

    score = 100 if not active else round(100 * math.exp(-penalty / DECAY_SCALE))
    return Posture(
        score=score,
        grade=_grade(score),
        active_findings=len(active),
        by_severity=by_severity,
    )
