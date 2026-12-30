"""Tests for the Venery posture score."""

from __future__ import annotations

from venery.models import Finding
from venery.posture import compute_posture


def _f(severity: str, status: str = "open") -> Finding:
    return Finding(id=severity + status, title="t", severity=severity, status=status)


def test_clean_posture_is_perfect() -> None:
    p = compute_posture([])
    assert p.score == 100
    assert p.grade == "A"
    assert p.active_findings == 0


def test_resolved_findings_do_not_count() -> None:
    findings = [_f("critical", "fixed"), _f("high", "mitigated"), _f("critical", "refuted")]
    p = compute_posture(findings)
    assert p.score == 100
    assert p.active_findings == 0


def test_confirmed_critical_hurts_more_than_predicted() -> None:
    confirmed = compute_posture([_f("critical", "confirmed")]).score
    predicted = compute_posture([_f("critical", "predicted")]).score
    assert confirmed < predicted < 100


def test_severity_ordering() -> None:
    crit = compute_posture([_f("critical", "open")]).score
    low = compute_posture([_f("low", "open")]).score
    assert crit < low < 100


def test_score_degrades_and_grades() -> None:
    many = compute_posture([_f("critical", "confirmed") for _ in range(8)])
    assert many.score < 40
    assert many.grade == "F"
    assert many.active_findings == 8
    assert many.by_severity["critical"] == 8
