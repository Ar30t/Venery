"""Tests for the Lymer re-model diff (pure, no LLM/store)."""

from __future__ import annotations

from lymer.diff import diff_models
from lymer.schemas import Threat, ThreatModelResult


def _t(stable_id: str, title: str, severity: str = "medium") -> Threat:
    return Threat(
        stable_id=stable_id,
        title=title,
        component="API",
        stride="Tampering",
        description="d",
        severity=severity,
    )


def _model(*threats: Threat) -> ThreatModelResult:
    return ThreatModelResult(name="Sys", summary="s", threats=list(threats))


def test_diff_detects_added_removed_and_unchanged() -> None:
    old = _model(_t("a", "Keeps"), _t("b", "Goes away"))
    new = _model(_t("a", "Keeps"), _t("c", "Brand new"))
    d = diff_models(old, new)
    assert [x.stable_id for x in d.added] == ["c"]
    assert [x.stable_id for x in d.removed] == ["b"]
    assert d.unchanged == 1
    assert d.severity_changed == []


def test_diff_detects_severity_change_direction() -> None:
    old = _model(_t("a", "Esc", severity="low"))
    new = _model(_t("a", "Esc", severity="critical"))
    d = diff_models(old, new)
    assert len(d.severity_changed) == 1
    change = d.severity_changed[0]
    assert change.from_severity == "low"
    assert change.to_severity == "critical"
    assert change.direction == "up"
    assert d.added == []
    assert d.removed == []


def test_diff_is_stable_id_keyed_not_title_keyed() -> None:
    # Same stable_id, reworded title -> not churn (counts as unchanged).
    old = _model(_t("a", "SQL injection in login"))
    new = _model(_t("a", "SQLi via the login form"))
    d = diff_models(old, new)
    assert d.added == []
    assert d.removed == []
    assert d.unchanged == 1


def test_diff_sorts_added_most_severe_first() -> None:
    new = _model(_t("a", "low one", "low"), _t("b", "crit one", "critical"))
    d = diff_models(_model(), new)
    assert [x.severity for x in d.added] == ["critical", "low"]


def test_diff_empty_when_identical() -> None:
    m = _model(_t("a", "x"), _t("b", "y"))
    d = diff_models(m, m)
    assert d.added == []
    assert d.removed == []
    assert d.severity_changed == []
    assert d.unchanged == 2
