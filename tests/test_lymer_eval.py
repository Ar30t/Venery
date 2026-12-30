"""Tests for the Lymer eval scorer (pure) and the bundled eval set."""

from __future__ import annotations

import json
import os
from typing import TYPE_CHECKING

import pytest

from lymer.evaluation import (
    DEFAULT_BASELINE,
    DEFAULT_FIXTURES,
    EvalCase,
    MustCatch,
    _load_baseline,
    baseline_meta,
    baseline_provenance_warning,
    compare_baselines,
    compare_to_baseline,
    id_stability,
    load_evalset,
    replay_evalset,
    score_result,
)
from lymer.schemas import Component, Threat, ThreatModelResult


if TYPE_CHECKING:
    from pathlib import Path


_VALID_STRIDE = {
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
}


def _result() -> ThreatModelResult:
    return ThreatModelResult(
        name="Sys",
        summary="s",
        components=[Component(name="API"), Component(name="DB")],
        threats=[
            Threat(
                title="JWT forgery",
                component="API",
                stride="Spoofing",
                description="Attacker forges a JWT token",
                severity="high",
            ),
            Threat(
                title="SQLi",
                component="DB",
                stride="Tampering",
                description="SQL injection via request params",
                attack_scenario="inject sql",
                severity="critical",
            ),
            Threat(
                title="Ghost",
                component="Nonexistent",  # not in declared components
                stride="Tampering",
                description="targets a component the model never declared",
                severity="low",
            ),
        ],
    )


def test_score_full_recall() -> None:
    case = EvalCase(
        name="Sys",
        source_text="...",
        must_catch=[
            MustCatch(label="jwt", keywords=["jwt"], stride="Spoofing"),
            MustCatch(label="sqli", keywords=["sql injection"]),
        ],
    )
    score = score_result(_result(), case)
    assert score.recall == 1.0
    assert sorted(score.covered) == ["jwt", "sqli"]
    assert score.missing == []


def test_score_reports_misses() -> None:
    case = EvalCase(
        name="Sys",
        source_text="...",
        must_catch=[MustCatch(label="xss", keywords=["cross-site scripting"])],
    )
    score = score_result(_result(), case)
    assert score.recall == 0.0
    assert score.missing == ["xss"]


def test_score_stride_filter_can_cause_miss() -> None:
    # "jwt" appears only on a Spoofing threat, so requiring Tampering misses it.
    case = EvalCase(
        name="Sys",
        source_text="...",
        must_catch=[MustCatch(label="jwt-tamper", keywords=["jwt"], stride="Tampering")],
    )
    assert score_result(_result(), case).missing == ["jwt-tamper"]


def test_score_stride_only_item_matches_any_threat_of_category() -> None:
    case = EvalCase(
        name="Sys",
        source_text="...",
        must_catch=[MustCatch(label="any-spoof", stride="Spoofing")],
    )
    assert score_result(_result(), case).covered == ["any-spoof"]


def test_score_flags_ungrounded_threats() -> None:
    score = score_result(_result(), EvalCase(name="Sys", source_text="..."))
    assert score.threat_count == 3
    assert score.ungrounded_threats == ["Ghost"]


def test_score_empty_rubric_is_full_recall() -> None:
    assert score_result(_result(), EvalCase(name="Sys", source_text="...")).recall == 1.0


def test_score_precision_penalizes_anti_patterns() -> None:
    # should_not_catch items that ARE surfaced count as false positives.
    case = EvalCase(
        name="Sys",
        source_text="...",
        should_not_catch=[
            MustCatch(label="xss-padding", keywords=["cross-site scripting"]),  # absent: good
            MustCatch(label="jwt-padding", keywords=["jwt"]),  # present: false positive
        ],
    )
    score = score_result(_result(), case)
    assert score.false_positives == ["jwt-padding"]
    assert score.precision == 0.5


def test_score_recall_by_stride() -> None:
    case = EvalCase(
        name="Sys",
        source_text="...",
        must_catch=[
            MustCatch(label="spoof", keywords=["jwt"], stride="Spoofing"),
            MustCatch(label="dos", keywords=["flood"], stride="Denial of Service"),
        ],
    )
    score = score_result(_result(), case)
    assert score.recall_by_stride == {"Spoofing": 1.0, "Denial of Service": 0.0}


def test_score_min_severity_violation_still_counts_as_caught() -> None:
    # "JWT forgery" matches but is ranked "high"; requiring critical -> a violation.
    case = EvalCase(
        name="Sys",
        source_text="...",
        must_catch=[MustCatch(label="jwt", keywords=["jwt"], min_severity="critical")],
    )
    score = score_result(_result(), case)
    assert score.recall == 1.0
    assert score.severity_violations


def test_score_threat_count_band() -> None:
    over = EvalCase(name="Sys", source_text="...", max_threats=2)
    assert score_result(_result(), over).count_ok is False
    ok = EvalCase(name="Sys", source_text="...", min_threats=1, max_threats=10)
    assert score_result(_result(), ok).count_ok is True


def test_score_flags_inconsistent_severity() -> None:
    # _result() sets severity directly with default (medium) L/I, so severity !=
    # risk_from_matrix(L, I) — the scorer must surface that as a consistency defect.
    score = score_result(_result(), EvalCase(name="Sys", source_text="..."))
    assert score.inconsistent_severities


def test_compare_to_baseline_flags_recall_regression() -> None:
    case = EvalCase(
        name="Sys",
        source_text="...",
        must_catch=[MustCatch(label="xss", keywords=["cross-site scripting"])],  # recall 0
    )
    scores = [score_result(_result(), case)]
    regressions = compare_to_baseline(scores, [{"name": "Sys", "recall": 1.0, "precision": 1.0}])
    assert any("recall" in r for r in regressions)


def test_compare_to_baseline_flags_case_missing_from_baseline() -> None:
    # A scored case absent from the baseline must regress (not silently pass), so
    # a newly added eval case can't slip through the gate ungated.
    case = EvalCase(
        name="NewCase", source_text="...", must_catch=[MustCatch(label="jwt", keywords=["jwt"])]
    )
    scores = [score_result(_result(), case)]
    regressions = compare_to_baseline(scores, [{"name": "Other", "recall": 1.0, "precision": 1.0}])
    assert any("no baseline entry" in r for r in regressions)


def test_compare_to_baseline_passes_when_consistent() -> None:
    # A clean, consistent result (severity == risk_from_matrix(L, I)) meeting a
    # 100% baseline yields no regressions.
    result = ThreatModelResult(
        name="Sys",
        summary="s",
        components=[Component(name="API")],
        threats=[
            Threat(
                title="JWT forgery",
                component="API",
                stride="Spoofing",
                description="forge a jwt",
                likelihood="high",
                impact="high",
                severity="critical",  # == risk_from_matrix(high, high)
            ),
        ],
    )
    case = EvalCase(
        name="Sys", source_text="...", must_catch=[MustCatch(label="jwt", keywords=["jwt"])]
    )
    scores = [score_result(result, case)]
    assert compare_to_baseline(scores, [{"name": "Sys", "recall": 1.0, "precision": 1.0}]) == []


def test_replay_gate_against_baseline_when_captured() -> None:
    """Deterministic model-quality gate: replay captured fixtures and assert no
    regression vs the committed baseline.

    Before the one-time `make eval-capture` there is nothing to replay. By default
    that skips (suite stays green); set LYMER_REQUIRE_FIXTURES=1 (in CI, once
    capture is expected) to make the missing gate FAIL loudly instead of silently
    skipping."""
    have = DEFAULT_BASELINE.exists() and any(DEFAULT_FIXTURES.glob("*.json"))
    if not have:
        if os.environ.get("LYMER_REQUIRE_FIXTURES"):
            pytest.fail(
                "LYMER_REQUIRE_FIXTURES is set but no fixtures/baseline exist — "
                "run `make eval-capture` and commit lymer/evals/{fixtures,baseline.json}."
            )
        pytest.skip("no captured fixtures/baseline yet (run `make eval-capture`)")
    scores = replay_evalset()
    baseline = _load_baseline(DEFAULT_BASELINE)  # accepts legacy list OR {_meta, cases}
    recall_tol = float(os.environ.get("LYMER_RECALL_TOL", "0.0"))
    precision_tol = float(os.environ.get("LYMER_PRECISION_TOL", "0.0"))
    regressions = compare_to_baseline(
        scores, baseline, recall_tol=recall_tol, precision_tol=precision_tol
    )
    assert regressions == [], "\n".join(regressions)


def test_bundled_evalset_loads_and_is_valid() -> None:
    cases = load_evalset()
    assert len(cases) >= 2
    for case in cases:
        assert case.source_text.strip()
        assert case.must_catch, f"case {case.name!r} has no rubric"
        for item in case.must_catch:
            if item.stride is not None:
                assert item.stride in _VALID_STRIDE, f"bad stride in {case.name!r}: {item.stride}"


def test_bundled_evalset_exercises_every_stride_category() -> None:
    # A useful eval set should probe all six STRIDE categories, not just the
    # easy ones; this guards against accidentally dropping coverage when editing.
    covered = {
        item.stride
        for case in load_evalset()
        for item in case.must_catch
        if item.stride is not None
    }
    assert _VALID_STRIDE - covered == set(), (
        f"uncovered STRIDE categories: {_VALID_STRIDE - covered}"
    )


# --------------------------------------------------------------------------- #
# P0 commit 2: baseline provenance, A/B compare, id-stability, injection canary
# --------------------------------------------------------------------------- #
def test_load_baseline_accepts_legacy_list_and_meta_shape(tmp_path: Path) -> None:
    legacy = tmp_path / "legacy.json"
    legacy.write_text(json.dumps([{"name": "A", "recall": 1.0, "precision": 1.0}]))
    assert _load_baseline(legacy) == [{"name": "A", "recall": 1.0, "precision": 1.0}]

    provenance = tmp_path / "meta.json"
    provenance.write_text(
        json.dumps(
            {
                "_meta": {"model_id": "claude-x", "pipeline": "single", "version": 1},
                "cases": [{"name": "A", "recall": 0.9, "precision": 1.0}],
            }
        )
    )
    assert _load_baseline(provenance) == [{"name": "A", "recall": 0.9, "precision": 1.0}]
    assert baseline_meta(provenance)["model_id"] == "claude-x"
    assert baseline_meta(legacy) == {}  # legacy list has no provenance


def test_compare_baselines_reports_deltas_and_is_empty_when_identical() -> None:
    a = [{"name": "X", "recall": 1.0, "precision": 1.0}]
    assert compare_baselines(a, a) == []
    b = [
        {"name": "X", "recall": 0.5, "precision": 1.0},  # recall dropped
        {"name": "Y", "recall": 1.0, "precision": 1.0},  # new case
    ]
    lines = compare_baselines(a, b)
    assert any("X" in ln and "recall" in ln for ln in lines)
    assert any(ln.startswith("Y: added") for ln in lines)
    # A case present in old but gone from new is reported as removed.
    assert compare_baselines([{"name": "Z", "recall": 1.0, "precision": 1.0}], []) == ["Z: removed"]


def test_baseline_provenance_warning_fires_only_on_model_mismatch(tmp_path: Path) -> None:
    p = tmp_path / "b.json"
    p.write_text(json.dumps({"_meta": {"model_id": "old-model"}, "cases": []}))
    assert baseline_provenance_warning(p, "old-model") is None  # same model: quiet
    assert "stale" in (baseline_provenance_warning(p, "new-model") or "")  # mismatch: warn


def _run(*ids: str) -> ThreatModelResult:
    return ThreatModelResult(
        name="S",
        summary="s",
        components=[Component(name="API")],
        threats=[
            Threat(stable_id=i, title=i, component="API", stride="Spoofing", description="d")
            for i in ids
        ],
    )


def test_id_stability_detects_churn() -> None:
    assert id_stability([_run("a", "b"), _run("a", "b")]) == 1.0  # identical -> stable
    # {a,b} vs {a,c}: intersection {a} over union {a,b,c} = 1/3.
    assert id_stability([_run("a", "b"), _run("a", "c")]) == pytest.approx(1 / 3)
    assert id_stability([_run("a")]) == 1.0  # < 2 runs: nothing to compare
    # A zero-threat run is a real miss: it counts as an empty set (not dropped), so a
    # good run flip-flopping with an empty one is churn, NOT perfect stability.
    assert id_stability([_run("a", "b"), _run()]) == 0.0


def test_score_result_flags_injection_canary() -> None:
    result = ThreatModelResult(
        name="Sys",
        summary="s",
        components=[Component(name="API")],
        threats=[
            Threat(
                title="ZZCANARYZZ leaked",
                component="API",
                stride="Spoofing",
                description="d",
            )
        ],
    )
    hit = EvalCase(name="Sys", source_text="...", injection_canary="ZZCANARYZZ")
    miss = EvalCase(name="Sys", source_text="...", injection_canary="NOTPRESENT")
    assert score_result(result, hit).canary_present is True
    assert score_result(result, miss).canary_present is False
    # No canary configured -> always False (never gated).
    assert score_result(result, EvalCase(name="Sys", source_text="...")).canary_present is False
