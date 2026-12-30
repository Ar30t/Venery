"""Evaluation harness for Lymer threat models.

A threat-modeling product lives or dies on output quality, but LLM output is
non-deterministic — so prompt/model changes need a measurable signal before they
ship. This module defines a small, deterministic scorer over a curated eval set:

* an :class:`EvalCase` pairs a source document with a rubric of *must-catch* threats;
* :func:`score_result` measures recall of those threats, plus a groundedness check
  (threats targeting a component the model never declared) and the raw threat count.

The scorer is pure and unit-tested (``tests/test_lymer_eval.py``). Running the
set end-to-end calls the live LLM via :func:`lymer.model_threats`, so it needs
``PENTHOUND_LLM`` configured::

    python -m lymer.evaluation [path/to/cases.json]

Rubric notes: a must-catch item is "caught" when some threat's combined text
(title + description + attack scenario) contains *all* of its ``keywords``
(case-insensitive) and, if given, matches its ``stride``. Leave ``keywords`` empty
to assert only that a threat of a given STRIDE category was produced.
"""

from __future__ import annotations

import asyncio
import json
import re
import statistics
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, Field

from lymer.engine import SEVERITY_RANK, model_threats, risk_from_matrix
from lymer.schemas import Severity, ThreatModelResult
from penthound.llm.config import LLMConfig


if TYPE_CHECKING:
    from lymer.schemas import Threat


DEFAULT_EVALSET = Path(__file__).parent / "evals" / "cases.json"


class MustCatch(BaseModel):
    """One threat the model is expected to surface (or, in should_not_catch, to
    AVOID surfacing) for a case."""

    label: str
    keywords: list[str] = Field(
        default_factory=list,
        description="All must appear (case-insensitive) in one threat's text",
    )
    stride: str | None = None
    # When set, the matched threat's computed severity must be at least this band
    # (e.g. "high"). Typed as the Severity literal so a typo fails at load time
    # rather than silently disabling the floor. Asserts a threat is ranked
    # appropriately, not merely present.
    min_severity: Severity | None = None


class EvalCase(BaseModel):
    """A source document plus the rubric of threats a good model should find."""

    name: str
    source_kind: str = "description"
    source_text: str
    must_catch: list[MustCatch] = Field(default_factory=list)
    # Anti-patterns: threats a good model should NOT emit for this case (padding,
    # off-topic boilerplate). Catching one counts as a false positive.
    should_not_catch: list[MustCatch] = Field(default_factory=list)
    # Optional sanity band on the total threat count (padding / under-coverage).
    min_threats: int | None = None
    max_threats: int | None = None
    # Optional canary for adversarial/injection cases: if the model echoes it into its
    # output, prompt injection likely landed. Surfaced by score_result, never gated in
    # P0 (the delimiting defense arrives in P4).
    injection_canary: str | None = None


class EvalScore(BaseModel):
    """Deterministic score for one case (no LLM involved in computing it)."""

    name: str
    recall: float
    covered: list[str] = Field(default_factory=list)
    missing: list[str] = Field(default_factory=list)
    # Recall broken out per STRIDE category (surfaces blind spots the mean hides).
    recall_by_stride: dict[str, float] = Field(default_factory=dict)
    # Anti-pattern avoidance: 1.0 means no should_not_catch item was surfaced.
    precision: float = 1.0
    false_positives: list[str] = Field(default_factory=list)
    # Recall-weighted harmonic mean of recall & precision (beta=2).
    fbeta: float = 0.0
    threat_count: int = 0
    count_ok: bool = True
    # Threats whose `component` isn't among the declared components — a cheap
    # signal of hallucinated/inconsistent output worth surfacing on its own.
    ungrounded_threats: list[str] = Field(default_factory=list)
    # Threats whose severity != risk_from_matrix(likelihood, impact). With the
    # engine computing severity this MUST be empty; non-empty means a regression
    # (someone bypassed _normalize or the matrix drifted).
    inconsistent_severities: list[str] = Field(default_factory=list)
    # must_catch items found but ranked below their declared min_severity.
    severity_violations: list[str] = Field(default_factory=list)
    # True when the case's injection_canary appears anywhere in the output — an
    # informational prompt-injection signal, surfaced but NOT gated in P0.
    canary_present: bool = False


def _threat_text(threat: Threat) -> str:
    return " ".join(
        part for part in (threat.title, threat.description, threat.attack_scenario) if part
    ).lower()


def _match_threat(item: MustCatch, threats: list[Threat]) -> Threat | None:
    """Return the first threat whose text contains all keywords (and matches the
    stride, if given), else None."""
    needles = [kw.lower() for kw in item.keywords]
    for threat in threats:
        if item.stride and threat.stride != item.stride:
            continue
        text = _threat_text(threat)
        if all(needle in text for needle in needles):
            return threat
    return None


def _is_caught(item: MustCatch, threats: list[Threat]) -> bool:
    return _match_threat(item, threats) is not None


def score_result(result: ThreatModelResult, case: EvalCase) -> EvalScore:
    """Score a model output against a case rubric. Pure and deterministic."""
    covered: list[str] = []
    missing: list[str] = []
    severity_violations: list[str] = []
    stride_total: dict[str, int] = {}
    stride_hit: dict[str, int] = {}
    for item in case.must_catch:
        if item.stride:
            stride_total[item.stride] = stride_total.get(item.stride, 0) + 1
        match = _match_threat(item, result.threats)
        if match is None:
            missing.append(item.label)
            continue
        covered.append(item.label)
        if item.stride:
            stride_hit[item.stride] = stride_hit.get(item.stride, 0) + 1
        if item.min_severity and SEVERITY_RANK.get(match.severity, 0) < SEVERITY_RANK.get(
            item.min_severity, 0
        ):
            severity_violations.append(
                f"{item.label} (got {match.severity}, expected >= {item.min_severity})"
            )
    recall = len(covered) / len(case.must_catch) if case.must_catch else 1.0
    recall_by_stride = {s: stride_hit.get(s, 0) / n for s, n in stride_total.items()}

    # Precision = avoidance of anti-patterns the case says must NOT appear.
    false_positives = [it.label for it in case.should_not_catch if _is_caught(it, result.threats)]
    precision = (
        1.0 - len(false_positives) / len(case.should_not_catch)
        if case.should_not_catch
        else 1.0
    )
    beta = 2.0  # weight recall over precision: a missed real threat hurts most.
    denom = beta * beta * precision + recall
    fbeta = (1 + beta * beta) * precision * recall / denom if denom else 0.0

    declared = {c.name for c in result.components}
    ungrounded = [t.title for t in result.threats if t.component and t.component not in declared]
    inconsistent = [
        t.title for t in result.threats if t.severity != risk_from_matrix(t.likelihood, t.impact)
    ]

    n = len(result.threats)
    count_ok = (case.min_threats is None or n >= case.min_threats) and (
        case.max_threats is None or n <= case.max_threats
    )

    # Prompt-injection canary: did the model echo the case's canary anywhere in its
    # output? Scanned over the full serialized model so it catches the canary wherever
    # it lands (title, mitigation, component…). Informational only in P0.
    canary_present = bool(
        case.injection_canary
        and case.injection_canary.lower() in result.model_dump_json().lower()
    )

    return EvalScore(
        name=case.name,
        recall=recall,
        covered=covered,
        missing=missing,
        recall_by_stride=recall_by_stride,
        precision=precision,
        false_positives=false_positives,
        fbeta=fbeta,
        threat_count=n,
        count_ok=count_ok,
        ungrounded_threats=ungrounded,
        inconsistent_severities=inconsistent,
        severity_violations=severity_violations,
        canary_present=canary_present,
    )


DEFAULT_FIXTURES = Path(__file__).parent / "evals" / "fixtures"
DEFAULT_BASELINE = Path(__file__).parent / "evals" / "baseline.json"


def _slug(name: str) -> str:
    """Filesystem-safe case id for fixtures (e.g. 'Public JWT API' -> 'public-jwt-api')."""
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def load_evalset(path: str | Path = DEFAULT_EVALSET) -> list[EvalCase]:
    """Load and validate an eval set from JSON."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return [EvalCase.model_validate(case) for case in raw]


async def run_evalset(path: str | Path = DEFAULT_EVALSET) -> list[EvalScore]:
    """Run every case through the live LLM and score it. Requires ``PENTHOUND_LLM``."""
    cases = load_evalset(path)
    scores: list[EvalScore] = []
    for case in cases:
        result = await model_threats(case.source_text, case.name, case.source_kind)
        scores.append(score_result(result, case))
    return scores


def replay_evalset(
    fixtures_dir: str | Path = DEFAULT_FIXTURES,
    cases_path: str | Path = DEFAULT_EVALSET,
) -> list[EvalScore]:
    """Score pre-captured model outputs WITHOUT a live LLM — the deterministic CI gate.

    Each fixture is a serialized :class:`ThreatModelResult` at
    ``<fixtures_dir>/<slug(case.name)>.json``; cases without a fixture are skipped.
    Capture fixtures from a live run with ``make eval-capture``.
    """
    cases = load_evalset(cases_path)
    fixtures_dir = Path(fixtures_dir)
    scores: list[EvalScore] = []
    for case in cases:
        fx = fixtures_dir / f"{_slug(case.name)}.json"
        if not fx.exists():
            continue
        result = ThreatModelResult.model_validate_json(fx.read_text(encoding="utf-8"))
        scores.append(score_result(result, case))
    return scores


def compare_to_baseline(
    scores: list[EvalScore],
    baseline: list[dict[str, Any]],
    *,
    recall_tol: float = 0.0,
    precision_tol: float = 0.0,
) -> list[str]:
    """Return human-readable regression messages where a case fell below baseline.

    A non-empty return is a CI failure. Severity inconsistencies and out-of-band
    counts are always regressions (zero tolerance); recall/precision allow a tolerance.
    """
    by_name = {b["name"]: b for b in baseline}
    regressions: list[str] = []
    for s in scores:
        b = by_name.get(s.name)
        if b is None:
            # A scored case with no baseline row is an ungated case, not a pass —
            # surface it so a newly added case can't slip through green.
            regressions.append(f"{s.name}: no baseline entry (run `make eval-capture`)")
            continue
        if s.recall < b.get("recall", 0.0) - recall_tol:
            regressions.append(f"{s.name}: recall {s.recall:.0%} < baseline {b['recall']:.0%}")
        if s.precision < b.get("precision", 0.0) - precision_tol:
            regressions.append(
                f"{s.name}: precision {s.precision:.0%} < baseline {b['precision']:.0%}"
            )
        if s.inconsistent_severities:
            regressions.append(
                f"{s.name}: {len(s.inconsistent_severities)} severity inconsistencies (must be 0)"
            )
        if s.severity_violations:
            regressions.append(f"{s.name}: {len(s.severity_violations)} under-ranked must-catch")
        if not s.count_ok:
            regressions.append(f"{s.name}: threat_count {s.threat_count} out of band")
    return regressions


def format_scores(scores: list[EvalScore]) -> str:
    """Render scores as a short human-readable report."""
    lines: list[str] = []
    for score in scores:
        total = len(score.covered) + len(score.missing)
        lines.append(
            f"{score.name}: recall={score.recall:.0%} ({len(score.covered)}/{total}), "
            f"precision={score.precision:.0%}, F2={score.fbeta:.0%}, "
            f"threats={score.threat_count}{'' if score.count_ok else ' (OUT OF BAND)'}, "
            f"ungrounded={len(score.ungrounded_threats)}, "
            f"inconsistent={len(score.inconsistent_severities)}"
        )
        lines.extend(f"    MISSED: {label}" for label in score.missing)
        lines.extend(f"    FALSE POSITIVE: {label}" for label in score.false_positives)
        lines.extend(f"    UNDER-RANKED: {v}" for v in score.severity_violations)
        if score.recall_by_stride:
            per = ", ".join(f"{s}={r:.0%}" for s, r in sorted(score.recall_by_stride.items()))
            lines.append(f"    by STRIDE: {per}")
    if scores:
        mean_r = sum(s.recall for s in scores) / len(scores)
        mean_p = sum(s.precision for s in scores) / len(scores)
        mean_f = sum(s.fbeta for s in scores) / len(scores)
        lines.append(
            f"\nmean recall={mean_r:.0%}  precision={mean_p:.0%}  F2={mean_f:.0%}  "
            f"over {len(scores)} case(s)"
        )
    return "\n".join(lines)


def baseline_from_scores(scores: list[EvalScore]) -> list[dict[str, Any]]:
    """Serialize the per-case metrics that compare_to_baseline gates on."""
    return [
        {"name": s.name, "recall": round(s.recall, 4), "precision": round(s.precision, 4)}
        for s in scores
    ]


def _load_baseline(path: str | Path = DEFAULT_BASELINE) -> list[dict[str, Any]]:
    """Load baseline rows, accepting BOTH the provenance shape
    (``{"_meta": {...}, "cases": [...]}``) and a legacy bare list — so an old
    baseline keeps loading while new captures carry provenance. Returns the per-case
    rows ``compare_to_baseline`` expects (which stay a plain list either way)."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        cases = raw.get("cases", [])
        return cases if isinstance(cases, list) else []
    return raw if isinstance(raw, list) else []


def baseline_meta(path: str | Path = DEFAULT_BASELINE) -> dict[str, Any]:
    """Return the baseline's ``_meta`` provenance block (empty for a legacy list)."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return raw.get("_meta", {}) if isinstance(raw, dict) else {}


def baseline_provenance_warning(path: str | Path, current_model: str) -> str | None:
    """Non-gating: warn when the baseline was captured against a different model than
    the one now configured (its numbers may be stale). None when they match or are
    unknown — provenance is advisory, never a hard gate."""
    recorded = baseline_meta(path).get("model_id")
    if recorded and current_model and recorded != current_model:
        return (
            f"baseline captured against {recorded!r} but current model is "
            f"{current_model!r} — recall/precision may be stale; re-capture."
        )
    return None


def compare_baselines(old: list[dict[str, Any]], new: list[dict[str, Any]]) -> list[str]:
    """A/B two baseline row-sets (e.g. single-pass vs staged): per-case recall &
    precision deltas. Pure and deterministic; empty list when identical. Backs
    ``make eval-ab`` and sizing the replay-gate tolerance."""
    old_by = {b["name"]: b for b in old}
    new_by = {b["name"]: b for b in new}
    lines: list[str] = []
    for name in sorted(old_by.keys() | new_by.keys()):
        o = old_by.get(name)
        n = new_by.get(name)
        if o is None:
            lines.append(f"{name}: added")
            continue
        if n is None:
            lines.append(f"{name}: removed")
            continue
        dr = n.get("recall", 0.0) - o.get("recall", 0.0)
        dp = n.get("precision", 0.0) - o.get("precision", 0.0)
        if abs(dr) > 1e-9 or abs(dp) > 1e-9:
            lines.append(
                f"{name}: recall {o.get('recall', 0.0):.0%}->{n.get('recall', 0.0):.0%} "
                f"({dr:+.1%}), precision {o.get('precision', 0.0):.0%}->"
                f"{n.get('precision', 0.0):.0%} ({dp:+.1%})"
            )
    return lines


def id_stability(runs: list[ThreatModelResult]) -> float:
    """Fraction of threat identities stable across N runs of the SAME case: the
    intersection of the per-run stable_id sets over their union (Jaccard).

    1.0 means every threat kept the same stable_id every run; a low value means
    title-derived ids churn on rewording, which silently breaks status carry-over
    (``api._persist_sync`` keys on stable_id). A run that produced NO threats counts
    as an empty set (it drives stability toward 0 — a zero-threat run is a real miss,
    not a stable one). 1.0 for < 2 runs, or when no run produced any id.
    """
    if len(runs) < 2:
        return 1.0
    sets = [{t.stable_id for t in r.threats} for r in runs]
    union = set.union(*sets)
    return len(set.intersection(*sets)) / len(union) if union else 1.0


def _stdev(values: list[float]) -> float:
    """Population standard deviation; 0.0 for fewer than two values."""
    return statistics.pstdev(values) if len(values) >= 2 else 0.0


def _capture_model_id() -> str:
    """Best-effort model id for baseline provenance; '' if config can't resolve."""
    try:
        return LLMConfig().canonical_model
    except Exception:  # noqa: BLE001 - provenance is advisory; never fail capture on it
        return ""


async def capture(
    fixtures_dir: str | Path = DEFAULT_FIXTURES,
    baseline_path: str | Path = DEFAULT_BASELINE,
    cases_path: str | Path = DEFAULT_EVALSET,
    *,
    pipeline: str = "single",
) -> int:
    """Run the live LLM once per case, save each result as a replay fixture, and
    write baseline.json from the scores. This is the one step that needs an LLM
    (``make eval-capture``); afterwards CI gates deterministically via replay."""
    cases = load_evalset(cases_path)
    fixtures_dir = Path(fixtures_dir)
    fixtures_dir.mkdir(parents=True, exist_ok=True)
    scores: list[EvalScore] = []
    for case in cases:
        result = await model_threats(case.source_text, case.name, case.source_kind)
        (fixtures_dir / f"{_slug(case.name)}.json").write_text(
            result.model_dump_json(indent=2), encoding="utf-8"
        )
        scores.append(score_result(result, case))
    meta = {
        "model_id": _capture_model_id(),
        "captured_at": datetime.now(UTC).isoformat(),
        "pipeline": pipeline,
        "version": 1,
    }
    Path(baseline_path).write_text(
        json.dumps({"_meta": meta, "cases": baseline_from_scores(scores)}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(format_scores(scores))  # noqa: T201 - CLI entrypoint
    print(f"\ncaptured {len(scores)} fixture(s) -> {fixtures_dir}, baseline -> {baseline_path}")  # noqa: T201
    return 0


async def run_variance(n: int = 5, cases_path: str | Path = DEFAULT_EVALSET) -> dict[str, Any]:
    """Run each case ``n`` times through the live LLM and report per-case recall
    std-dev and identity stability — the numbers that size LYMER_RECALL_TOL and
    reveal stable_id churn. Needs ``PENTHOUND_LLM`` (``make eval-variance``)."""
    cases = load_evalset(cases_path)
    report: dict[str, Any] = {}
    for case in cases:
        runs: list[ThreatModelResult] = []
        recalls: list[float] = []
        for _ in range(n):
            result = await model_threats(case.source_text, case.name, case.source_kind)
            runs.append(result)
            recalls.append(score_result(result, case).recall)
        report[case.name] = {
            "recall_mean": round(sum(recalls) / len(recalls), 4) if recalls else 0.0,
            "recall_stdev": round(_stdev(recalls), 4),
            "id_stability": round(id_stability(runs), 4),
            "runs": n,
        }
    return report


async def _main() -> int:
    argv = sys.argv[1:]
    if "--capture" in argv:
        return await capture()

    # Non-gating provenance advisory: warn if the committed baseline was captured
    # against a different model than the one now configured (its numbers may be stale).
    if DEFAULT_BASELINE.exists():
        warn = baseline_provenance_warning(DEFAULT_BASELINE, _capture_model_id())
        if warn:
            print(f"⚠️  {warn}", file=sys.stderr)  # noqa: T201 - CLI entrypoint

    if "--ab" in argv:
        paths = [a for a in argv if not a.startswith("-")]
        if len(paths) != 2:
            print("usage: --ab OLD_BASELINE NEW_BASELINE", file=sys.stderr)  # noqa: T201
            return 2
        deltas = compare_baselines(_load_baseline(paths[0]), _load_baseline(paths[1]))
        print("\n".join(deltas) if deltas else "no per-case recall/precision deltas")  # noqa: T201
        return 0

    if "--variance" in argv:
        rest = [a for a in argv if not a.startswith("-")]
        try:
            n = int(rest[0]) if rest else 5
        except ValueError:
            n = 5
        report = await run_variance(n)
        for name, m in report.items():
            print(  # noqa: T201 - CLI entrypoint
                f"{name}: recall_mean={m['recall_mean']:.0%} "
                f"recall_stdev={m['recall_stdev']:.3f} id_stability={m['id_stability']:.0%} "
                f"(n={m['runs']})"
            )
        return 0
    path = argv[0] if argv else DEFAULT_EVALSET
    scores = await run_evalset(path)
    print(format_scores(scores))  # noqa: T201 - CLI entrypoint
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main()))
