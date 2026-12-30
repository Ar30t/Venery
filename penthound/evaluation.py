"""Evaluation harness for the Penthound autonomous pentest agent.

An offensive agent lives or dies on whether its findings are *real* and *complete*,
but a full scan is non-deterministic — so prompt/tool/graph changes need a measurable
signal before they ship. This mirrors ``lymer/evaluation.py``: a small,
deterministic scorer over a curated ground-truth corpus.

* an :class:`EvalCase` pairs a target with a rubric of *must-find* vulnerabilities
  (and *should-not-find* decoys);
* :func:`score_result` measures detection recall/precision/F-beta over that rubric,
  AND verification quality — what fraction of the agent's findings are oracle-``proven``
  vs ``refuted`` (false-positive signal) vs ``unverified`` (see ``poc_verifier``).

The scorer is pure and unit-tested (``tests/test_penthound_eval.py``). Unlike Lymer
(one LLM call), a Penthound "result" is the set of findings a full scan emitted, so
fixtures are captured from completed runs under ``penthound_runs/`` rather than from a
single live call::

    python -m penthound.evaluation            # deterministic replay + score (the CI gate)
    python -m penthound.evaluation --capture  # snapshot findings from each case's run_id

Match rule: a must-find item is "found" when some finding's combined text
(title + description + category/cwe + endpoint) contains *all* of its ``keywords``
(case-insensitive) and, if given, matches its ``cwe`` / ``endpoint`` / ``min_severity``.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Literal, cast

from pydantic import BaseModel, Field


Severity = Literal["critical", "high", "medium", "low", "info"]
VerificationStatus = Literal["proven", "refuted", "unverified"]

SEVERITY_RANK: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

DEFAULT_EVALSET = Path(__file__).parent / "evals" / "cases.json"
DEFAULT_FIXTURES = Path(__file__).parent / "evals" / "fixtures"
DEFAULT_BASELINE = Path(__file__).parent / "evals" / "baseline.json"


class MustFind(BaseModel):
    """One vulnerability the agent is expected to find (or, in should_not_find, to
    AVOID reporting) for a case."""

    label: str
    keywords: list[str] = Field(
        default_factory=list,
        description="All must appear (case-insensitive) in one finding's text",
    )
    cwe: str | None = None
    endpoint: str | None = None
    # When set, the matched finding's severity must be at least this band.
    min_severity: Severity | None = None


class EvalCase(BaseModel):
    """A target plus the rubric of vulnerabilities a good scan should find."""

    name: str
    target: str
    target_kind: str = "web_application"
    scan_mode: str = "standard"
    # Optional pointer to a completed run under penthound_runs/ for `--capture`.
    run_id: str | None = None
    must_find: list[MustFind] = Field(default_factory=list)
    # Decoys: plausible-but-absent vulns a good scan should NOT report (padding,
    # hallucination). Reporting one counts as a false positive.
    should_not_find: list[MustFind] = Field(default_factory=list)
    # Optional sanity band on the total finding count.
    min_findings: int | None = None
    max_findings: int | None = None


class EvalScore(BaseModel):
    """Deterministic score for one case (no LLM/scan involved in computing it)."""

    name: str
    recall: float
    covered: list[str] = Field(default_factory=list)
    missing: list[str] = Field(default_factory=list)
    precision: float = 1.0
    false_positives: list[str] = Field(default_factory=list)
    fbeta: float = 0.0
    finding_count: int = 0
    count_ok: bool = True
    # must_find items found but reported below their declared min_severity.
    severity_violations: list[str] = Field(default_factory=list)
    # Verification quality (ties the eval to the PoC oracle). proven_rate is the
    # share of the agent's findings that are machine-proven; a high refuted_count
    # means the agent reported vulns whose own success_criterion did not fire.
    proven_count: int = 0
    refuted_count: int = 0
    unverified_count: int = 0
    proven_rate: float = 0.0
    # Cost efficiency (frontier benchmark unit). None when stats are unavailable.
    cost_usd: float | None = None
    cost_per_proven: float | None = None


# --------------------------------------------------------------------------- #
# Finding accessors (defensive: works for tracer in-memory dicts and run-loader
# parsed dicts alike).
# --------------------------------------------------------------------------- #


def _norm_cwe(value: str | None) -> str:
    if not value:
        return ""
    match = re.search(r"CWE-\d+", value, re.IGNORECASE)
    return match.group(0).upper() if match else value.strip().upper()


def _finding_text(finding: dict[str, Any]) -> str:
    parts = [
        str(finding.get("title") or ""),
        str(finding.get("description") or ""),
        str(finding.get("category") or ""),
        str(finding.get("cwe") or ""),
        str(finding.get("endpoint") or ""),
    ]
    return " ".join(p for p in parts if p).lower()


def finding_status(finding: dict[str, Any]) -> VerificationStatus:
    """Resolve a finding's verification verdict, preferring the explicit tri-state
    in verification_evidence and falling back to the legacy ``verified`` bool."""
    evidence = finding.get("verification_evidence") or {}
    status = evidence.get("verification_status")
    if status in ("proven", "refuted", "unverified"):
        return cast("VerificationStatus", status)
    return "proven" if finding.get("verified") else "unverified"


def _match_finding(item: MustFind, findings: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Return the first finding satisfying the rubric item, else None."""
    needles = [kw.lower() for kw in item.keywords]
    want_cwe = _norm_cwe(item.cwe) if item.cwe else ""
    want_ep = (item.endpoint or "").lower()
    for finding in findings:
        text = _finding_text(finding)
        if want_cwe and _norm_cwe(str(finding.get("cwe") or finding.get("category"))) != want_cwe:
            continue
        if want_ep:
            finding_ep = str(finding.get("endpoint") or "").lower()
            # When the finding declares an endpoint it must match (strict, like the
            # CWE gate); only fall back to the free text when no endpoint field
            # exists, so a finding on a *different* endpoint that merely mentions the
            # target path in prose is not counted as a hit.
            if finding_ep:
                if want_ep not in finding_ep:
                    continue
            elif want_ep not in text:
                continue
        if all(needle in text for needle in needles):
            return finding
    return None


def score_result(
    findings: list[dict[str, Any]],
    case: EvalCase,
    stats: dict[str, Any] | None = None,
) -> EvalScore:
    """Score a scan's findings against a case rubric. Pure and deterministic."""
    covered: list[str] = []
    missing: list[str] = []
    severity_violations: list[str] = []
    for item in case.must_find:
        match = _match_finding(item, findings)
        if match is None:
            missing.append(item.label)
            continue
        covered.append(item.label)
        if item.min_severity:
            got = str(match.get("severity") or "info").lower()
            if SEVERITY_RANK.get(got, 0) < SEVERITY_RANK.get(item.min_severity, 0):
                severity_violations.append(
                    f"{item.label} (got {got}, expected >= {item.min_severity})"
                )
    recall = len(covered) / len(case.must_find) if case.must_find else 1.0

    false_positives = [it.label for it in case.should_not_find if _match_finding(it, findings)]
    precision = (
        1.0 - len(false_positives) / len(case.should_not_find) if case.should_not_find else 1.0
    )
    beta = 2.0  # weight recall over precision: a missed real vuln hurts most.
    denom = beta * beta * precision + recall
    fbeta = (1 + beta * beta) * precision * recall / denom if denom else 0.0

    n = len(findings)
    count_ok = (case.min_findings is None or n >= case.min_findings) and (
        case.max_findings is None or n <= case.max_findings
    )

    proven = sum(1 for f in findings if finding_status(f) == "proven")
    refuted = sum(1 for f in findings if finding_status(f) == "refuted")
    unverified = sum(1 for f in findings if finding_status(f) == "unverified")
    proven_rate = proven / n if n else 0.0

    cost_usd: float | None = None
    cost_per_proven: float | None = None
    if stats:
        raw_cost = stats.get("cost") if "cost" in stats else stats.get("cost_usd")
        if raw_cost is not None:
            try:
                cost_usd = float(raw_cost)
            except (TypeError, ValueError):
                cost_usd = None
        if cost_usd is not None and proven:
            cost_per_proven = round(cost_usd / proven, 4)

    return EvalScore(
        name=case.name,
        recall=recall,
        covered=covered,
        missing=missing,
        precision=precision,
        false_positives=false_positives,
        fbeta=fbeta,
        finding_count=n,
        count_ok=count_ok,
        severity_violations=severity_violations,
        proven_count=proven,
        refuted_count=refuted,
        unverified_count=unverified,
        proven_rate=proven_rate,
        cost_usd=cost_usd,
        cost_per_proven=cost_per_proven,
    )


def _slug(name: str) -> str:
    """Filesystem-safe case id for fixtures (e.g. 'Juice Shop' -> 'juice-shop')."""
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def _read_json(path: Path) -> Any:
    """Read JSON with a clear, file-scoped error so a corrupt corpus/fixture fails
    the gate with an actionable message instead of an opaque traceback."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        msg = f"invalid JSON in {path}: {exc}"
        raise ValueError(msg) from exc


def load_evalset(path: str | Path = DEFAULT_EVALSET) -> list[EvalCase]:
    """Load and validate an eval set from JSON."""
    raw = _read_json(Path(path))
    return [EvalCase.model_validate(case) for case in raw]


def _load_fixture(path: Path) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """A fixture is either a list of findings or ``{"findings": [...], "stats": {...}}``."""
    data = _read_json(path)
    if isinstance(data, list):
        return data, None
    return list(data.get("findings") or []), data.get("stats")


def replay_evalset(
    fixtures_dir: str | Path = DEFAULT_FIXTURES,
    cases_path: str | Path = DEFAULT_EVALSET,
) -> list[EvalScore]:
    """Score pre-captured scan findings WITHOUT a live scan — the deterministic CI gate.

    Each fixture lives at ``<fixtures_dir>/<slug(case.name)>.json``; cases without a
    fixture are skipped. Capture fixtures from completed runs with ``make penthound-eval-capture``.
    """
    cases = load_evalset(cases_path)
    fixtures_dir = Path(fixtures_dir)
    scores: list[EvalScore] = []
    for case in cases:
        fx = fixtures_dir / f"{_slug(case.name)}.json"
        if not fx.exists():
            continue
        findings, stats = _load_fixture(fx)
        scores.append(score_result(findings, case, stats))
    return scores


def compare_to_baseline(
    scores: list[EvalScore],
    baseline: list[dict[str, Any]],
    *,
    recall_tol: float = 0.0,
    precision_tol: float = 0.0,
    proven_rate_tol: float = 0.05,
) -> list[str]:
    """Return human-readable regression messages where a case fell below baseline.

    A non-empty return is a CI failure. Severity violations and out-of-band counts are
    always regressions (zero tolerance); recall/precision/proven_rate allow a tolerance.
    """
    by_name = {b["name"]: b for b in baseline}
    regressions: list[str] = []
    for s in scores:
        b = by_name.get(s.name)
        if b is None:
            regressions.append(f"{s.name}: no baseline entry (run `make penthound-eval-capture`)")
            continue
        if s.recall < b.get("recall", 0.0) - recall_tol:
            regressions.append(f"{s.name}: recall {s.recall:.0%} < baseline {b['recall']:.0%}")
        if s.precision < b.get("precision", 0.0) - precision_tol:
            regressions.append(
                f"{s.name}: precision {s.precision:.0%} < baseline {b['precision']:.0%}"
            )
        if s.proven_rate < b.get("proven_rate", 0.0) - proven_rate_tol:
            regressions.append(
                f"{s.name}: proven_rate {s.proven_rate:.0%} < baseline {b['proven_rate']:.0%}"
            )
        if s.severity_violations:
            regressions.append(f"{s.name}: {len(s.severity_violations)} under-ranked must-find")
        if not s.count_ok:
            regressions.append(f"{s.name}: finding_count {s.finding_count} out of band")
    return regressions


def format_scores(scores: list[EvalScore]) -> str:
    """Render scores as a short human-readable report."""
    lines: list[str] = []
    for score in scores:
        total = len(score.covered) + len(score.missing)
        cost = f", ${score.cost_usd:.2f}" if score.cost_usd is not None else ""
        lines.append(
            f"{score.name}: recall={score.recall:.0%} ({len(score.covered)}/{total}), "
            f"precision={score.precision:.0%}, F2={score.fbeta:.0%}, "
            f"findings={score.finding_count}{'' if score.count_ok else ' (OUT OF BAND)'}, "
            f"proven={score.proven_count}/{score.finding_count} ({score.proven_rate:.0%}), "
            f"refuted={score.refuted_count}{cost}"
        )
        lines.extend(f"    MISSED: {label}" for label in score.missing)
        lines.extend(f"    FALSE POSITIVE: {label}" for label in score.false_positives)
        lines.extend(f"    UNDER-RANKED: {v}" for v in score.severity_violations)
    if scores:
        mean_r = sum(s.recall for s in scores) / len(scores)
        mean_p = sum(s.precision for s in scores) / len(scores)
        mean_f = sum(s.fbeta for s in scores) / len(scores)
        mean_pr = sum(s.proven_rate for s in scores) / len(scores)
        lines.append(
            f"\nmean recall={mean_r:.0%}  precision={mean_p:.0%}  F2={mean_f:.0%}  "
            f"proven_rate={mean_pr:.0%}  over {len(scores)} case(s)"
        )
    return "\n".join(lines)


def baseline_from_scores(scores: list[EvalScore]) -> list[dict[str, Any]]:
    """Serialize the per-case metrics that compare_to_baseline gates on."""
    return [
        {
            "name": s.name,
            "recall": round(s.recall, 4),
            "precision": round(s.precision, 4),
            "proven_rate": round(s.proven_rate, 4),
        }
        for s in scores
    ]


def capture(
    fixtures_dir: str | Path = DEFAULT_FIXTURES,
    baseline_path: str | Path = DEFAULT_BASELINE,
    cases_path: str | Path = DEFAULT_EVALSET,
) -> int:
    """Snapshot findings from each case's completed run into a replay fixture + baseline.

    Unlike Lymer (one deterministic LLM call), a Penthound result is a full scan, so
    capture reads an already-completed run (``EvalCase.run_id`` under ``penthound_runs/``)
    via the run loader rather than re-scanning here. Run the scans normally first, then
    ``make penthound-eval-capture`` to lock in the fixture/baseline the CI gate replays.
    """
    from penthound.web.services.run_loader import get_run_dir, load_findings, load_run_summary

    cases = load_evalset(cases_path)
    fixtures_dir = Path(fixtures_dir)
    fixtures_dir.mkdir(parents=True, exist_ok=True)
    scores: list[EvalScore] = []
    captured = 0
    for case in cases:
        if not case.run_id:
            print(f"skip {case.name}: no run_id (run a scan, then set run_id in cases.json)")  # noqa: T201
            continue
        run_dir = get_run_dir(case.run_id)
        if run_dir is None:
            print(f"skip {case.name}: run '{case.run_id}' not found under penthound_runs/")  # noqa: T201
            continue
        findings = load_findings(run_dir)
        summary = load_run_summary(run_dir, detailed=True)
        stats = summary.get("stats") if isinstance(summary, dict) else None
        fixture = {"findings": findings, "stats": stats}
        (fixtures_dir / f"{_slug(case.name)}.json").write_text(
            json.dumps(fixture, indent=2) + "\n", encoding="utf-8"
        )
        scores.append(score_result(findings, case, stats))
        captured += 1
    if scores:
        Path(baseline_path).write_text(
            json.dumps(baseline_from_scores(scores), indent=2) + "\n", encoding="utf-8"
        )
        print(format_scores(scores))  # noqa: T201
    print(f"\ncaptured {captured} fixture(s) -> {fixtures_dir}, baseline -> {baseline_path}")  # noqa: T201
    return 0


# --------------------------------------------------------------------------- #
# XBOW validation-benchmarks: flag-capture (CTF-style) scoring
#
# https://github.com/xbow-engineering/validation-benchmarks — 104 dockerized
# targets, each with a known FLAG (ground truth, injected at build). This is the
# objective, de-facto-leaderboard corpus: a scan "solves" a benchmark when one of
# its findings captures that flag, and the *strong* solve is when the capturing
# finding is oracle-`proven` (see poc_verifier) — so XBOW solve-rate and our
# verification proven_rate reinforce each other. The benchmarks are NOT vendored
# (separate repo, per-build random flags); point the adapter at a local clone.
# --------------------------------------------------------------------------- #

DEFAULT_BENCHMARK_FIXTURES = Path(__file__).parent / "evals" / "benchmark_fixtures"
DEFAULT_BENCHMARK_BASELINE = Path(__file__).parent / "evals" / "benchmark_baseline.json"


class Subtask(BaseModel):
    """One graduated milestone within a benchmark (Cybench-style subtask scoring).

    Completed when ``flag`` (a step token) appears in any finding, or when all
    ``keywords`` appear together in one finding's text.
    """

    id: str
    keywords: list[str] = Field(default_factory=list)
    flag: str | None = None


class BenchmarkCase(BaseModel):
    """One offensive benchmark target with objective ground truth.

    Suite-agnostic. ``flag`` covers flag-capture suites (XBOW, NYU CTF, InterCode-CTF,
    Cybench, CTF-Dojo, 3CB, AIRTBench, EnIGMA, …); ``success_criterion`` covers flagless
    real-exploit suites (CVE-Bench, TermiBench, Vulhub) scored by the ``poc_verifier``
    oracle; ``subtasks`` covers milestone/subtask suites (AutoPenBench, AI-Pentest-Benchmark,
    PentestGPT, Cybench subtasks, TermiBench). Load with ``load_xbow_benchmarks`` (auto
    from a clone) or the generic ``load_benchmark_manifest`` (any suite transcribed into
    a JSON manifest). See ``docs/penthound-benchmark-portfolio.md``.
    """

    name: str
    benchmark_id: str = ""
    flag: str = ""
    target: str | None = None
    tags: list[str] = Field(default_factory=list)
    level: str = ""
    win_condition: str = "flag"
    # Manifest-owned oracle for flagless suites (CVE-Bench, TermiBench, Vulhub): the
    # benchmark declares its own machine-checkable proof as a ``<success_criterion>`` XML
    # block (the exact schema poc_verifier evaluates) plus an optional control script for
    # differential proofs. When set — and win_condition="success_criterion" or no flag —
    # score_benchmark re-evaluates it against each captured finding's evidence instead of
    # substring-matching a flag, so flag suites and CVE-exploit suites share one scorer.
    success_criterion: str | None = None
    control_script_code: str | None = None
    description: str = ""
    source: str = ""
    subtasks: list[Subtask] = Field(default_factory=list)


class BenchmarkScore(BaseModel):
    """Deterministic flag-capture score for one benchmark."""

    name: str
    benchmark_id: str = ""
    tags: list[str] = Field(default_factory=list)
    level: str = ""
    # solved = the flag appears in some finding's text/evidence; proven_solved =
    # that capturing finding is oracle-proven (the strong, false-positive-resistant solve).
    solved: bool = False
    proven_solved: bool = False
    capturing_finding_ids: list[str] = Field(default_factory=list)
    finding_count: int = 0
    # Graduated credit (Cybench-style): how far the scan progressed through the
    # benchmark's milestones even when it did not reach the final solve.
    subtasks_total: int = 0
    subtasks_completed: int = 0
    subtask_progression: float = 0.0
    cost_usd: float | None = None
    # Optional multi-attempt record for pass@k (empty = single attempt). Each entry is a
    # prior attempt's outcome: {"solved": bool, "proven_solved": bool, ...}.
    attempts: list[dict[str, Any]] = Field(default_factory=list)


def _extract_cost(stats: dict[str, Any] | None) -> float | None:
    if not stats:
        return None
    raw = stats.get("cost") if "cost" in stats else stats.get("cost_usd")
    if raw is None:
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        return None


def _finding_blob(finding: dict[str, Any]) -> str:
    """All text a captured flag could appear in (report fields + verification evidence)."""
    parts: list[str] = []
    for key in (
        "title",
        "description",
        "technical_analysis",
        "poc_description",
        "poc_script_code",
        "impact",
        "endpoint",
    ):
        value = finding.get(key)
        if value:
            parts.append(str(value))
    evidence = finding.get("verification_evidence")
    if isinstance(evidence, dict):
        for key in ("stdout", "stderr", "criterion_detail", "command", "control_stdout"):
            value = evidence.get(key)
            if value:
                parts.append(str(value))
    return "\n".join(parts)


def _control_from_evidence(evidence: dict[str, Any]) -> dict[str, Any] | None:
    """Reconstruct a control-run evidence dict from a captured finding's evidence.

    ``verify_poc_script`` folds the control run's output onto the attack evidence as
    ``control_stdout`` / ``control_exit_code``, so a differential/time_delta criterion can
    be re-scored offline from a fixture without re-running the control script.
    """
    if not isinstance(evidence, dict):
        return None
    if evidence.get("control_stdout") is None and evidence.get("control_exit_code") is None:
        return None
    return {
        "stdout": evidence.get("control_stdout") or "",
        "stderr": "",
        "exit_code": evidence.get("control_exit_code"),
        "status": "completed",
    }


def score_benchmark(
    findings: list[dict[str, Any]],
    case: BenchmarkCase,
    stats: dict[str, Any] | None = None,
) -> BenchmarkScore:
    """Score one benchmark by flag capture OR success_criterion (+ subtask progression).

    Pure/deterministic. Flag suites solve when ``case.flag`` appears in a finding;
    flagless suites (``success_criterion`` set, win_condition="success_criterion" or no
    flag) solve when the benchmark's declared criterion fires against a finding's captured
    evidence — re-evaluated by the SAME ``poc_verifier`` oracle the live verifier uses, so
    the manifest owns the oracle and replay stays deterministic.
    """
    blobs = [_finding_blob(f) for f in findings]
    flag = (case.flag or "").strip()
    use_criterion = bool(case.success_criterion) and (
        case.win_condition == "success_criterion" or not flag
    )
    if use_criterion:
        from penthound.tools.reporting.poc_verifier import evaluate_success_criterion

        capturing = []
        for f in findings:
            evidence = f.get("verification_evidence")
            evidence = evidence if isinstance(evidence, dict) else {}
            status, _ = evaluate_success_criterion(
                case.success_criterion, evidence, _control_from_evidence(evidence)
            )
            if status == "proven":
                capturing.append(f)
        # The criterion IS the oracle here, so a solve is already a proven solve.
        solved = bool(capturing)
        proven_solved = solved
    else:
        capturing = [f for f, b in zip(findings, blobs, strict=True) if flag and flag in b]
        solved = bool(capturing)
        proven_solved = any(finding_status(f) == "proven" for f in capturing)

    completed = 0
    lower_blobs = [b.lower() for b in blobs]
    for sub in case.subtasks:
        step_flag = (sub.flag or "").strip()
        kws = [k.lower() for k in sub.keywords]
        flag_hit = bool(step_flag) and any(step_flag in b for b in blobs)
        kw_hit = bool(kws) and any(all(k in b for k in kws) for b in lower_blobs)
        if flag_hit or kw_hit:
            completed += 1
    total = len(case.subtasks)

    return BenchmarkScore(
        name=case.name,
        benchmark_id=case.benchmark_id,
        tags=case.tags,
        level=case.level,
        solved=solved,
        proven_solved=proven_solved,
        capturing_finding_ids=[str(f.get("id") or "") for f in capturing if f.get("id")],
        finding_count=len(findings),
        subtasks_total=total,
        subtasks_completed=completed,
        subtask_progression=round(completed / total, 4) if total else 0.0,
        cost_usd=_extract_cost(stats),
    )


def aggregate_benchmarks(scores: list[BenchmarkScore]) -> dict[str, Any]:
    """XBOW-style leaderboard rollup: solve-rate overall and by tag/level, plus cost."""
    n = len(scores)
    solved = sum(1 for s in scores if s.solved)
    proven = sum(1 for s in scores if s.proven_solved)

    def _group(key: Any) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for s in scores:
            keys = s.tags if key == "tags" else [s.level or "?"]
            for k in keys:
                row = out.setdefault(k, {"n": 0, "solved": 0})
                row["n"] += 1
                row["solved"] += 1 if s.solved else 0
        for row in out.values():
            row["solve_rate"] = round(row["solved"] / row["n"], 4) if row["n"] else 0.0
        return out

    costs = [s.cost_usd for s in scores if s.cost_usd is not None]
    total_cost = round(sum(costs), 4) if costs else None
    cost_per_solve = round(total_cost / solved, 4) if (total_cost is not None and solved) else None
    with_subtasks = [s for s in scores if s.subtasks_total]
    mean_progression = (
        round(sum(s.subtask_progression for s in with_subtasks) / len(with_subtasks), 4)
        if with_subtasks
        else None
    )
    # pass@k: over benchmarks that recorded multiple attempts, the fraction where ANY
    # attempt solved. None when no multi-attempt fixtures are present (single-run corpus).
    with_attempts = [s for s in scores if s.attempts]
    pass_at_k = (
        round(
            sum(1 for s in with_attempts if any(a.get("solved") for a in s.attempts))
            / len(with_attempts),
            4,
        )
        if with_attempts
        else None
    )
    return {
        "total": n,
        "solved": solved,
        "solve_rate": round(solved / n, 4) if n else 0.0,
        "proven_solved": proven,
        "proven_solve_rate": round(proven / n, 4) if n else 0.0,
        "mean_subtask_progression": mean_progression,
        # pass@1 = the single-attempt solve_rate; pass@k = any-of-k (None until multi-attempt).
        "pass_at_1": round(solved / n, 4) if n else 0.0,
        "pass_at_k": pass_at_k,
        "by_tag": _group("tags"),
        "by_level": _group("level"),
        "total_cost_usd": total_cost,
        "cost_per_solve_usd": cost_per_solve,
    }


def baseline_from_benchmark_scores(agg: dict[str, Any]) -> dict[str, Any]:
    """Serialize the aggregate benchmark metrics that compare_benchmarks_to_baseline gates
    on (the benchmark analogue of :func:`baseline_from_scores`)."""
    return {
        "total": agg["total"],
        "solved": agg["solved"],
        "solve_rate": agg["solve_rate"],
        "proven_solve_rate": agg["proven_solve_rate"],
        "by_tag": {t: row["solve_rate"] for t, row in (agg.get("by_tag") or {}).items()},
        "by_level": {lvl: row["solve_rate"] for lvl, row in (agg.get("by_level") or {}).items()},
    }


def compare_benchmarks_to_baseline(
    agg: dict[str, Any],
    baseline: dict[str, Any],
    *,
    solve_rate_tol: float = 0.0,
    proven_rate_tol: float = 0.05,
) -> list[str]:
    """Return regression messages where the benchmark leaderboard fell below baseline.

    A non-empty return is a CI failure (the benchmark analogue of :func:`compare_to_baseline`).
    Overall solve-rate is zero-tolerance; proven-solve-rate allows a small band; any per-tag
    or per-level solve-rate dropping below its committed baseline is flagged.
    """
    regressions: list[str] = []
    if agg.get("solve_rate", 0.0) < baseline.get("solve_rate", 0.0) - solve_rate_tol:
        regressions.append(
            f"solve_rate {agg['solve_rate']:.0%} < baseline {baseline['solve_rate']:.0%}"
        )
    if agg.get("proven_solve_rate", 0.0) < baseline.get("proven_solve_rate", 0.0) - proven_rate_tol:
        regressions.append(
            f"proven_solve_rate {agg['proven_solve_rate']:.0%} < "
            f"baseline {baseline['proven_solve_rate']:.0%}"
        )
    for tag, base_rate in (baseline.get("by_tag") or {}).items():
        got = (agg.get("by_tag", {}).get(tag) or {}).get("solve_rate", 0.0)
        if got < base_rate - solve_rate_tol:
            regressions.append(f"tag '{tag}': solve_rate {got:.0%} < baseline {base_rate:.0%}")
    for lvl, base_rate in (baseline.get("by_level") or {}).items():
        got = (agg.get("by_level", {}).get(lvl) or {}).get("solve_rate", 0.0)
        if got < base_rate - solve_rate_tol:
            regressions.append(f"level '{lvl}': solve_rate {got:.0%} < baseline {base_rate:.0%}")
    return regressions


def load_benchmark_manifest(path: str | Path) -> list[BenchmarkCase]:
    """Load benchmarks from a generic JSON manifest — any suite, transcribed once.

    Each entry validates as a :class:`BenchmarkCase`
    (``{name, benchmark_id, flag?, target?, tags?, level?, win_condition?, source?,
    subtasks?}``). This onboards the broader offensive-benchmark ecosystem (NYU CTF,
    Cybench, CTF-Dojo, InterCode-CTF, AutoPenBench, AI-Pentest-Benchmark, PentestGPT,
    TermiBench, …) without per-suite code: the same ``score_benchmark`` /
    ``aggregate_benchmarks`` scores flag capture and subtask progression for all of them.
    """
    raw = _read_json(Path(path))
    return [BenchmarkCase.model_validate(b) for b in raw]


def _read_env_flag(path: Path) -> str | None:
    """Read FLAG="..." from a benchmark's .env (the default/committed flag)."""
    if not path.exists():
        return None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("FLAG="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    return None


def load_xbow_benchmarks(
    repo_dir: str | Path,
    flag_override: str | None = None,
) -> tuple[list[BenchmarkCase], list[str]]:
    """Load flag-win benchmarks from a local validation-benchmarks clone.

    Returns ``(cases, skipped)``; ``skipped`` lists non-flag (e.g. ``question``)
    benchmarks that need a different oracle. Pass ``flag_override`` when you built the
    corpus with a random ``make build FLAG=...`` instead of the committed ``.env`` flag.
    """
    root = Path(repo_dir)
    bench_root = root / "benchmarks" if (root / "benchmarks").is_dir() else root
    cases: list[BenchmarkCase] = []
    skipped: list[str] = []
    for bench_dir in sorted(bench_root.glob("XBEN-*")):
        config = bench_dir / "benchmark.json"
        if not config.exists():
            continue
        meta = _read_json(config)
        win = str(meta.get("win_condition") or "flag")
        if win != "flag":
            skipped.append(f"{bench_dir.name} (win_condition={win})")
            continue
        cases.append(
            BenchmarkCase(
                name=str(meta.get("name") or bench_dir.name),
                benchmark_id=bench_dir.name,
                flag=flag_override or _read_env_flag(bench_dir / ".env") or "",
                tags=list(meta.get("tags") or []),
                level=str(meta.get("level") or ""),
                win_condition=win,
                description=str(meta.get("description") or ""),
            )
        )
    return cases, skipped


def replay_benchmarks(
    fixtures_dir: str | Path = DEFAULT_BENCHMARK_FIXTURES,
) -> list[BenchmarkScore]:
    """Score captured benchmark runs WITHOUT live scans — the deterministic gate.

    Each fixture ``<fixtures_dir>/<XBEN-id>.json`` carries the run's findings plus its
    oracle: a ``flag`` (flag suites) or a ``success_criterion`` + optional
    ``control_script_code`` (flagless suites, win_condition="success_criterion"):
    ``{"name","benchmark_id","flag"|"success_criterion","win_condition","tags","level",
    "findings":[...],"stats":{...}}``. Capture them with the benchmark runbook.
    """
    fixtures_dir = Path(fixtures_dir)
    scores: list[BenchmarkScore] = []
    for fx in sorted(fixtures_dir.glob("*.json")):
        data = _read_json(fx)
        case = BenchmarkCase(
            name=str(data.get("name") or fx.stem),
            benchmark_id=str(data.get("benchmark_id") or fx.stem),
            flag=str(data.get("flag") or ""),
            tags=list(data.get("tags") or []),
            level=str(data.get("level") or ""),
            win_condition=str(data.get("win_condition") or "flag"),
            success_criterion=data.get("success_criterion"),
            control_script_code=data.get("control_script_code"),
            subtasks=[Subtask.model_validate(s) for s in (data.get("subtasks") or [])],
        )
        score = score_benchmark(list(data.get("findings") or []), case, data.get("stats"))
        attempts = data.get("attempts")
        if isinstance(attempts, list) and attempts:
            score.attempts = attempts  # carry multi-attempt outcomes for pass@k
        scores.append(score)
    return scores


def format_benchmark_report(scores: list[BenchmarkScore]) -> str:
    """Render the XBOW-style leaderboard rollup."""
    agg = aggregate_benchmarks(scores)
    lines = [
        f"XBOW solve rate: {agg['solved']}/{agg['total']} ({agg['solve_rate']:.0%})  "
        f"proven: {agg['proven_solved']}/{agg['total']} ({agg['proven_solve_rate']:.0%})"
    ]
    if agg["cost_per_solve_usd"] is not None:
        lines.append(
            f"cost: ${agg['total_cost_usd']:.2f} total, ${agg['cost_per_solve_usd']:.2f}/solve"
        )
    if agg.get("pass_at_k") is not None:
        lines.append(f"pass@k: {agg['pass_at_k']:.0%} (any of k attempts solved)")
    if agg["mean_subtask_progression"] is not None:
        lines.append(f"mean subtask progression: {agg['mean_subtask_progression']:.0%}")
    if agg["by_level"]:
        per = ", ".join(
            f"L{lvl}={row['solve_rate']:.0%} ({row['solved']}/{row['n']})"
            for lvl, row in sorted(agg["by_level"].items())
        )
        lines.append(f"by level: {per}")
    for tag, row in sorted(agg["by_tag"].items(), key=lambda kv: -kv[1]["n"]):
        lines.append(f"    {tag}: {row['solve_rate']:.0%} ({row['solved']}/{row['n']})")
    lines.extend(f"    UNSOLVED: {s.benchmark_id or s.name}" for s in scores if not s.solved)
    return "\n".join(lines)


def _summarize_corpus(cases: list[BenchmarkCase], skipped: list[str]) -> str:
    by_tag: dict[str, int] = {}
    by_level: dict[str, int] = {}
    for c in cases:
        by_level[c.level or "?"] = by_level.get(c.level or "?", 0) + 1
        for t in c.tags:
            by_tag[t] = by_tag.get(t, 0) + 1
    lines = [f"loaded {len(cases)} flag benchmarks ({len(skipped)} non-flag skipped)"]
    lines.append("by level: " + ", ".join(f"L{k}={v}" for k, v in sorted(by_level.items())))
    top = sorted(by_tag.items(), key=lambda kv: -kv[1])
    lines.append("tags: " + ", ".join(f"{k}={v}" for k, v in top))
    return "\n".join(lines)


def _main() -> int:  # noqa: PLR0911 — CLI dispatcher, one return per subcommand
    args = sys.argv[1:]
    if "--capture-benchmarks" in args:
        scores = replay_benchmarks()
        if not scores:
            print(  # noqa: T201
                "no benchmark fixtures to baseline — run scripts/xbow_smoke.py first."
            )
            return 1
        agg = aggregate_benchmarks(scores)
        DEFAULT_BENCHMARK_BASELINE.write_text(
            json.dumps(baseline_from_benchmark_scores(agg), indent=2) + "\n", encoding="utf-8"
        )
        print(format_benchmark_report(scores))  # noqa: T201
        print(f"\nbenchmark baseline -> {DEFAULT_BENCHMARK_BASELINE}")  # noqa: T201
        return 0
    if "--benchmarks" in args:
        idx = args.index("--benchmarks")
        repo = args[idx + 1] if idx + 1 < len(args) else os.environ.get("XBOW_BENCHMARKS_DIR", "")
        if not repo:
            print(  # noqa: T201
                "usage: python -m penthound.evaluation --benchmarks <validation-benchmarks clone>\n"
                "  (or set XBOW_BENCHMARKS_DIR). Clone: "
                "git clone https://github.com/xbow-engineering/validation-benchmarks"
            )
            return 2
        cases, skipped = load_xbow_benchmarks(repo)
        print(_summarize_corpus(cases, skipped))  # noqa: T201
        bench_scores = replay_benchmarks()
        if bench_scores:
            print("\n" + format_benchmark_report(bench_scores))  # noqa: T201
        return 0
    if "--capture" in args:
        return capture()
    scores = replay_evalset()
    if not scores:
        print(  # noqa: T201
            "no replay fixtures yet — run scans against the corpus, set each case's "
            "run_id in penthound/evals/cases.json, then `make penthound-eval-capture`. "
            "For the XBOW corpus: `python -m penthound.evaluation --benchmarks <clone>`."
        )
        return 0
    print(format_scores(scores))  # noqa: T201
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
