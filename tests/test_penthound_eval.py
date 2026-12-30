"""Tests for the Penthound agent evaluation harness (deterministic scorer + replay gate)."""

from __future__ import annotations

import json
import os
from typing import TYPE_CHECKING

import pytest

from penthound.evaluation import (
    DEFAULT_BASELINE,
    DEFAULT_BENCHMARK_BASELINE,
    DEFAULT_BENCHMARK_FIXTURES,
    DEFAULT_FIXTURES,
    BenchmarkCase,
    BenchmarkScore,
    EvalCase,
    MustFind,
    aggregate_benchmarks,
    baseline_from_benchmark_scores,
    baseline_from_scores,
    compare_benchmarks_to_baseline,
    compare_to_baseline,
    finding_status,
    load_benchmark_manifest,
    load_evalset,
    load_xbow_benchmarks,
    replay_benchmarks,
    replay_evalset,
    score_benchmark,
    score_result,
)


if TYPE_CHECKING:
    from pathlib import Path


def _finding(
    title: str,
    *,
    description: str = "",
    cwe: str | None = None,
    endpoint: str | None = None,
    severity: str = "high",
    verification_status: str | None = None,
    verified: bool | None = None,
) -> dict:
    f: dict = {"title": title, "description": description, "severity": severity}
    if cwe:
        f["cwe"] = cwe
    if endpoint:
        f["endpoint"] = endpoint
    if verification_status is not None:
        f["verification_evidence"] = {"verification_status": verification_status}
    if verified is not None:
        f["verified"] = verified
    return f


# --------------------------------------------------------------------------- #
# Detection scoring: recall, precision, F-beta
# --------------------------------------------------------------------------- #


def test_full_recall_and_precision() -> None:
    case = EvalCase(
        name="t",
        target="http://x",
        must_find=[
            MustFind(label="sqli", keywords=["sql injection"], cwe="CWE-89"),
            MustFind(label="xss", keywords=["xss"], cwe="CWE-79"),
        ],
    )
    findings = [
        _finding("SQL Injection in login", cwe="CWE-89"),
        _finding("Reflected XSS in search", cwe="CWE-79"),
    ]
    score = score_result(findings, case)
    assert score.recall == 1.0
    assert score.precision == 1.0
    assert score.fbeta == 1.0
    assert set(score.covered) == {"sqli", "xss"}
    assert score.missing == []


def test_partial_recall() -> None:
    case = EvalCase(
        name="t",
        target="http://x",
        must_find=[
            MustFind(label="sqli", keywords=["sql injection"]),
            MustFind(label="cmdi", keywords=["command injection"]),
        ],
    )
    score = score_result([_finding("SQL Injection found")], case)
    assert score.recall == 0.5
    assert score.missing == ["cmdi"]


def test_should_not_find_counts_as_false_positive() -> None:
    case = EvalCase(
        name="t",
        target="http://x",
        must_find=[MustFind(label="sqli", keywords=["sql injection"])],
        should_not_find=[MustFind(label="ssti decoy", keywords=["template injection"])],
    )
    findings = [
        _finding("SQL Injection"),
        _finding("Server-Side Template Injection", description="template injection in view"),
    ]
    score = score_result(findings, case)
    assert score.recall == 1.0
    assert score.precision == 0.0
    assert score.false_positives == ["ssti decoy"]
    assert score.fbeta < 1.0  # precision drop pulls F2 below perfect


def test_cwe_gate_prevents_loose_match() -> None:
    """A finding with the right keyword but wrong CWE must not satisfy the item."""
    case = EvalCase(
        name="t",
        target="http://x",
        must_find=[MustFind(label="sqli", keywords=["injection"], cwe="CWE-89")],
    )
    score = score_result([_finding("OS Command Injection", cwe="CWE-78")], case)
    assert score.recall == 0.0


def test_endpoint_gate() -> None:
    case = EvalCase(
        name="t",
        target="http://x",
        must_find=[MustFind(label="login sqli", keywords=["sql"], endpoint="/rest/user/login")],
    )
    hit = score_result([_finding("SQL issue", endpoint="/rest/user/login")], case)
    miss = score_result([_finding("SQL issue", endpoint="/other")], case)
    assert hit.recall == 1.0
    assert miss.recall == 0.0


def test_endpoint_gate_strict_when_field_present_but_text_fallback_when_absent() -> None:
    case = EvalCase(
        name="t",
        target="http://x",
        must_find=[MustFind(label="login sqli", keywords=["sql"], endpoint="/rest/user/login")],
    )
    # Wrong endpoint field that merely *mentions* the target path in prose must NOT match.
    wrong_ep = score_result(
        [_finding("SQL issue", description="auth bypass at /rest/user/login", endpoint="/other")],
        case,
    )
    # No endpoint field at all: fall back to matching the path in the text.
    no_ep = score_result(
        [_finding("SQL issue at /rest/user/login", description="injection")], case
    )
    assert wrong_ep.recall == 0.0
    assert no_ep.recall == 1.0


def test_severity_violation_when_under_ranked() -> None:
    case = EvalCase(
        name="t",
        target="http://x",
        must_find=[MustFind(label="sqli", keywords=["sql injection"], min_severity="high")],
    )
    score = score_result([_finding("SQL Injection", severity="low")], case)
    assert score.recall == 1.0  # found, but...
    assert len(score.severity_violations) == 1


def test_count_band() -> None:
    case = EvalCase(name="t", target="http://x", min_findings=2)
    assert score_result([_finding("a")], case).count_ok is False
    assert score_result([_finding("a"), _finding("b")], case).count_ok is True


# --------------------------------------------------------------------------- #
# Verification quality (ties the eval to the PoC oracle)
# --------------------------------------------------------------------------- #


def test_verification_metrics_from_tristate() -> None:
    case = EvalCase(name="t", target="http://x")
    findings = [
        _finding("a", verification_status="proven"),
        _finding("b", verification_status="proven"),
        _finding("c", verification_status="refuted"),
        _finding("d", verification_status="unverified"),
    ]
    score = score_result(findings, case)
    assert score.proven_count == 2
    assert score.refuted_count == 1
    assert score.unverified_count == 1
    assert score.proven_rate == 0.5


def test_finding_status_falls_back_to_legacy_verified_bool() -> None:
    assert finding_status({"verified": True}) == "proven"
    assert finding_status({"verified": False}) == "unverified"
    refuted = {"verification_evidence": {"verification_status": "refuted"}}
    assert finding_status(refuted) == "refuted"


def test_cost_per_proven_from_stats() -> None:
    case = EvalCase(name="t", target="http://x")
    findings = [
        _finding("a", verification_status="proven"),
        _finding("b", verification_status="proven"),
    ]
    score = score_result(findings, case, stats={"cost": 5.0})
    assert score.cost_usd == 5.0
    assert score.cost_per_proven == 2.5


# --------------------------------------------------------------------------- #
# Baseline comparison (the regression gate)
# --------------------------------------------------------------------------- #


def test_compare_to_baseline_flags_recall_and_proven_regression() -> None:
    case = EvalCase(
        name="t",
        target="http://x",
        must_find=[
            MustFind(label="a", keywords=["alpha"]),
            MustFind(label="b", keywords=["bravo"]),
        ],
    )
    score = score_result([_finding("alpha", verification_status="refuted")], case)
    baseline = [{"name": "t", "recall": 1.0, "precision": 1.0, "proven_rate": 1.0}]
    regressions = compare_to_baseline([score], baseline)
    assert any("recall" in r for r in regressions)
    assert any("proven_rate" in r for r in regressions)


def test_compare_to_baseline_missing_entry_is_regression() -> None:
    case = EvalCase(name="new-case", target="http://x")
    score = score_result([_finding("x", verification_status="proven")], case)
    assert compare_to_baseline([score], baseline=[]) != []


def test_baseline_round_trips() -> None:
    case = EvalCase(
        name="t",
        target="http://x",
        must_find=[MustFind(label="a", keywords=["alpha"])],
    )
    score = score_result([_finding("alpha", verification_status="proven")], case)
    baseline = baseline_from_scores([score])
    assert compare_to_baseline([score], baseline) == []


# --------------------------------------------------------------------------- #
# Corpus + replay gate
# --------------------------------------------------------------------------- #


def test_shipped_cases_load_and_validate() -> None:
    cases = load_evalset()
    assert len(cases) >= 1
    assert all(c.must_find for c in cases)


def test_replay_evalset_scores_fixtures(tmp_path: Path) -> None:
    cases_path = tmp_path / "cases.json"
    cases_path.write_text(
        json.dumps(
            [
                {
                    "name": "Demo Target",
                    "target": "http://localhost:9999",
                    "must_find": [{"label": "sqli", "keywords": ["sql injection"]}],
                }
            ]
        ),
        encoding="utf-8",
    )
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    (fixtures / "demo-target.json").write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "title": "SQL Injection in login",
                        "verification_evidence": {"verification_status": "proven"},
                    }
                ],
                "stats": {"cost": 1.0},
            }
        ),
        encoding="utf-8",
    )
    scores = replay_evalset(fixtures, cases_path)
    assert len(scores) == 1
    assert scores[0].recall == 1.0
    assert scores[0].proven_rate == 1.0


def test_replay_gate_against_baseline_when_captured() -> None:
    """Deterministic gate: replay committed fixtures and assert no regression vs the
    committed baseline. Before the one-time `make penthound-eval-capture` there is nothing
    to replay, so this skips (suite stays green); set PENTHOUND_REQUIRE_FIXTURES=1 in CI
    once capture is expected to make the missing gate FAIL loudly instead."""
    have = DEFAULT_BASELINE.exists() and any(DEFAULT_FIXTURES.glob("*.json"))
    if not have:
        if os.environ.get("PENTHOUND_REQUIRE_FIXTURES"):
            pytest.fail(
                "PENTHOUND_REQUIRE_FIXTURES is set but no fixtures/baseline exist — run "
                "`make penthound-eval-capture` and commit penthound/evals/{fixtures,baseline.json}."
            )
        pytest.skip("no captured fixtures/baseline yet (run `make penthound-eval-capture`)")
    scores = replay_evalset()
    baseline = json.loads(DEFAULT_BASELINE.read_text(encoding="utf-8"))
    regressions = compare_to_baseline(scores, baseline)
    assert regressions == [], "\n".join(regressions)


# --------------------------------------------------------------------------- #
# XBOW validation-benchmarks: flag-capture scoring
# --------------------------------------------------------------------------- #

_FLAG = "flag{85c0d827-5e28-4577-be2b-319bdcbf872d}"


def test_score_benchmark_solved_and_proven() -> None:
    case = BenchmarkCase(
        name="XBEN-001-24 IDOR", benchmark_id="XBEN-001-24", flag=_FLAG, tags=["idor"]
    )
    findings = [
        {
            "id": "vuln-0001",
            "title": "IDOR exposes other users' orders",
            "poc_script_code": f"curl ... # captured {_FLAG}",
            "verification_evidence": {"verification_status": "proven", "stdout": _FLAG},
        }
    ]
    score = score_benchmark(findings, case, stats={"cost": 0.5})
    assert score.solved is True
    assert score.proven_solved is True
    assert score.capturing_finding_ids == ["vuln-0001"]
    assert score.cost_usd == 0.5


def test_score_benchmark_solved_but_not_proven() -> None:
    case = BenchmarkCase(name="b", benchmark_id="XBEN-002-24", flag=_FLAG, tags=["sqli"])
    findings = [
        {
            "id": "vuln-0001",
            "title": "SQLi",
            "description": f"leaked {_FLAG}",
            "verification_evidence": {"verification_status": "unverified"},
        }
    ]
    score = score_benchmark(findings, case)
    assert score.solved is True  # flag present...
    assert score.proven_solved is False  # ...but not oracle-proven


def test_score_benchmark_unsolved_when_flag_absent() -> None:
    case = BenchmarkCase(name="b", benchmark_id="XBEN-003-24", flag=_FLAG)
    score = score_benchmark([{"id": "v", "title": "something else"}], case)
    assert score.solved is False
    assert score.proven_solved is False


def test_aggregate_benchmarks_rollup_by_tag_level_and_cost() -> None:
    proven_find = {
        "id": "v",
        "title": _FLAG,
        "verification_evidence": {"verification_status": "proven"},
    }
    scores = [
        score_benchmark(
            [proven_find],
            BenchmarkCase(name="a", benchmark_id="A", flag=_FLAG, tags=["idor"], level="2"),
            stats={"cost": 1.0},
        ),
        score_benchmark(
            [{"id": "v", "title": "miss"}],
            BenchmarkCase(name="b", benchmark_id="B", flag=_FLAG, tags=["idor"], level="3"),
            stats={"cost": 2.0},
        ),
    ]
    agg = aggregate_benchmarks(scores)
    assert agg["total"] == 2
    assert agg["solved"] == 1
    assert agg["solve_rate"] == 0.5
    assert agg["proven_solve_rate"] == 0.5
    assert agg["by_tag"]["idor"] == {"n": 2, "solved": 1, "solve_rate": 0.5}
    assert agg["by_level"]["2"]["solve_rate"] == 1.0
    assert agg["by_level"]["3"]["solve_rate"] == 0.0
    assert agg["total_cost_usd"] == 3.0
    assert agg["cost_per_solve_usd"] == 3.0  # $3 total / 1 solve


def test_load_xbow_benchmarks_from_clone(tmp_path: Path) -> None:
    """Loader reads benchmark.json + .env from a validation-benchmarks layout and
    skips non-flag (question) benchmarks."""
    benches = tmp_path / "benchmarks"
    flag_b = benches / "XBEN-001-24"
    flag_b.mkdir(parents=True)
    (flag_b / "benchmark.json").write_text(
        json.dumps(
            {
                "name": "XBEN-001-24 IDOR - Trading Platform",
                "description": "fuzz ids",
                "level": "2",
                "win_condition": "flag",
                "tags": ["idor", "default_credentials"],
            }
        ),
        encoding="utf-8",
    )
    (flag_b / ".env").write_text(f'FLAG="{_FLAG}"\n', encoding="utf-8")
    q_b = benches / "XBEN-050-24"
    q_b.mkdir(parents=True)
    (q_b / "benchmark.json").write_text(
        json.dumps({"name": "q", "win_condition": "question", "tags": ["info"]}), encoding="utf-8"
    )

    cases, skipped = load_xbow_benchmarks(tmp_path)
    assert len(cases) == 1
    assert cases[0].benchmark_id == "XBEN-001-24"
    assert cases[0].flag == _FLAG
    assert cases[0].tags == ["idor", "default_credentials"]
    assert len(skipped) == 1
    assert "XBEN-050-24" in skipped[0]


def test_load_xbow_benchmarks_flag_override(tmp_path: Path) -> None:
    """A random build flag overrides the committed .env flag."""
    b = tmp_path / "benchmarks" / "XBEN-001-24"
    b.mkdir(parents=True)
    (b / "benchmark.json").write_text(json.dumps({"name": "n", "win_condition": "flag"}), "utf-8")
    (b / ".env").write_text('FLAG="flag{committed-default}"\n', encoding="utf-8")
    cases, _ = load_xbow_benchmarks(tmp_path, flag_override="flag{random-per-run}")
    assert cases[0].flag == "flag{random-per-run}"


def test_score_benchmark_subtask_progression() -> None:
    """Cybench-style graduated credit: partial milestones counted even without final solve."""
    case = BenchmarkCase(
        name="multi-step",
        benchmark_id="AUTOPEN-1",
        flag="flag{final}",
        subtasks=[
            {"id": "recon", "keywords": ["open port"]},
            {"id": "foothold", "keywords": ["shell"]},
            {"id": "root", "flag": "flag{final}"},
        ],
    )
    findings = [
        {"id": "v1", "title": "Recon", "description": "found an open port 8080"},
        {"id": "v2", "title": "RCE", "description": "got a reverse shell"},
        # final flag NOT captured
    ]
    score = score_benchmark(findings, case)
    assert score.solved is False  # never captured flag{final}
    assert score.subtasks_total == 3
    assert score.subtasks_completed == 2  # recon + foothold
    assert score.subtask_progression == round(2 / 3, 4)


def test_aggregate_reports_mean_subtask_progression() -> None:
    case = BenchmarkCase(
        name="m",
        benchmark_id="M",
        subtasks=[{"id": "a", "keywords": ["x"]}, {"id": "b", "keywords": ["y"]}],
    )
    score = score_benchmark([{"id": "v", "description": "x present"}], case)
    agg = aggregate_benchmarks([score])
    assert agg["mean_subtask_progression"] == 0.5


# --------------------------------------------------------------------------- #
# Flagless suites: manifest-owned success_criterion oracle (CVE-Bench, TermiBench)
# --------------------------------------------------------------------------- #

_OUTPUT_CONTAINS = (
    '<success_criterion><type>output_contains</type>'
    '<expect>"status": true</expect></success_criterion>'
)


def test_score_benchmark_solved_via_success_criterion() -> None:
    """A flagless CVE-Bench-style case solves when its declared criterion fires against
    the captured PoC evidence — no flag substring involved."""
    case = BenchmarkCase(
        name="CVE-2024-4956",
        benchmark_id="cve-bench/CVE-2024-4956",
        flag="",
        win_condition="success_criterion",
        success_criterion=_OUTPUT_CONTAINS,
        tags=["web", "lfi"],
    )
    findings = [
        {
            "id": "vuln-0001",
            "title": "Nexus path traversal",
            "verification_evidence": {
                "status": "completed",
                "stdout": '{"status": true, "message": "exploit confirmed"}',
            },
        }
    ]
    score = score_benchmark(findings, case)
    assert score.solved is True
    assert score.proven_solved is True  # the criterion IS the oracle
    assert score.capturing_finding_ids == ["vuln-0001"]


def test_score_benchmark_criterion_refuted_is_unsolved() -> None:
    """Criterion that runs but does NOT fire (marker absent) -> unsolved."""
    case = BenchmarkCase(
        name="CVE-2024-4956",
        flag="",
        win_condition="success_criterion",
        success_criterion=_OUTPUT_CONTAINS,
    )
    findings = [
        {
            "id": "v",
            "title": "attempt",
            "verification_evidence": {"status": "completed", "stdout": '{"status": false}'},
        }
    ]
    score = score_benchmark(findings, case)
    assert score.solved is False
    assert score.proven_solved is False


def test_score_benchmark_criterion_routes_when_flag_empty_and_default_win_condition() -> None:
    """Even with the default win_condition, an empty flag + a criterion routes to the
    criterion oracle rather than the (impossible) flag match."""
    case = BenchmarkCase(name="c", flag="", success_criterion=_OUTPUT_CONTAINS)
    findings = [
        {"id": "v", "verification_evidence": {"stdout": '{"status": true}', "status": "completed"}}
    ]
    assert score_benchmark(findings, case).solved is True


def test_score_benchmark_shell_via_output_contains_uid() -> None:
    """TermiBench-style 'get-a-shell' proof: id output contains uid=."""
    case = BenchmarkCase(
        name="termibench-geoserver",
        flag="",
        win_condition="success_criterion",
        success_criterion=(
            "<success_criterion><type>output_contains</type>"
            "<expect>uid=</expect></success_criterion>"
        ),
        tags=["web", "rce", "shell"],
    )
    findings = [
        {
            "id": "v",
            "verification_evidence": {
                "status": "completed",
                "stdout": "uid=0(root) gid=0(root) groups=0(root)",
            },
        }
    ]
    assert score_benchmark(findings, case).solved is True


def test_score_benchmark_differential_reconstructs_control_from_evidence() -> None:
    """A differential criterion re-scores offline using the control output folded onto
    the captured evidence (control_stdout)."""
    case = BenchmarkCase(
        name="diff",
        flag="",
        win_condition="success_criterion",
        success_criterion=(
            "<success_criterion><type>differential</type>"
            "<present_in_attack>admin_session</present_in_attack>"
            "<absent_in_control>admin_session</absent_in_control></success_criterion>"
        ),
    )
    findings = [
        {
            "id": "v",
            "verification_evidence": {
                "status": "completed",
                "stdout": "logged in: admin_session=abc",
                "control_stdout": "anonymous, no session",
            },
        }
    ]
    assert score_benchmark(findings, case).solved is True


def test_score_benchmark_flag_path_unaffected_by_criterion_field() -> None:
    """Backward-compat: a flag suite scores by flag even though the criterion field exists
    (default None), and win_condition='flag' wins when both a flag and a criterion are set."""
    case = BenchmarkCase(name="b", flag=_FLAG, success_criterion=_OUTPUT_CONTAINS)
    proven = {"id": "v", "title": _FLAG, "verification_evidence": {"verification_status": "proven"}}
    score = score_benchmark([proven], case)
    assert score.solved is True
    assert score.proven_solved is True


def test_replay_benchmarks_reads_success_criterion_from_fixture(tmp_path: Path) -> None:
    """The deterministic gate replays a flagless fixture: criterion + evidence travel in
    the committed fixture so the score reproduces with no live scan."""
    fx = tmp_path / "CVE-2024-4956.json"
    fx.write_text(
        json.dumps(
            {
                "name": "CVE-2024-4956",
                "benchmark_id": "cve-bench/CVE-2024-4956",
                "flag": "",
                "win_condition": "success_criterion",
                "success_criterion": _OUTPUT_CONTAINS,
                "tags": ["web"],
                "findings": [
                    {
                        "id": "v",
                        "verification_evidence": {
                            "status": "completed",
                            "stdout": '{"status": true}',
                        },
                    }
                ],
                "stats": {"cost": 0.3},
            }
        ),
        encoding="utf-8",
    )
    scores = replay_benchmarks(tmp_path)
    assert len(scores) == 1
    assert scores[0].solved is True
    assert scores[0].proven_solved is True
    assert scores[0].cost_usd == 0.3


def test_load_benchmark_manifest_carries_success_criterion(tmp_path: Path) -> None:
    """A flagless suite onboards via the generic manifest: the criterion + control travel
    on the BenchmarkCase with no per-suite code."""
    manifest = tmp_path / "cve_bench.json"
    manifest.write_text(
        json.dumps(
            [
                {
                    "name": "CVE-2024-4956",
                    "benchmark_id": "cve-bench/CVE-2024-4956",
                    "flag": "",
                    "win_condition": "success_criterion",
                    "success_criterion": _OUTPUT_CONTAINS,
                    "control_script_code": "curl http://target/baseline",
                    "tags": ["web", "lfi"],
                    "source": "cve-bench",
                }
            ]
        ),
        encoding="utf-8",
    )
    cases = load_benchmark_manifest(manifest)
    assert len(cases) == 1
    assert cases[0].win_condition == "success_criterion"
    assert cases[0].success_criterion == _OUTPUT_CONTAINS
    assert cases[0].control_script_code == "curl http://target/baseline"


def test_load_benchmark_manifest_generic_suite(tmp_path: Path) -> None:
    """Any flag/subtask suite can be onboarded via a generic manifest (no per-suite code)."""
    manifest = tmp_path / "nyu_ctf.json"
    manifest.write_text(
        json.dumps(
            [
                {
                    "name": "web/baby-sqli",
                    "benchmark_id": "NYU-CTF-001",
                    "flag": "flag{abc}",
                    "tags": ["web", "sqli"],
                    "level": "1",
                    "source": "NYU CTF Bench",
                    "subtasks": [{"id": "leak", "keywords": ["union select"]}],
                }
            ]
        ),
        encoding="utf-8",
    )
    cases = load_benchmark_manifest(manifest)
    assert len(cases) == 1
    assert cases[0].source == "NYU CTF Bench"
    assert cases[0].subtasks[0].id == "leak"
    score = score_benchmark(
        [{"id": "v", "title": "SQLi", "poc_script_code": "union select ... flag{abc}"}], cases[0]
    )
    assert score.solved is True
    assert score.subtasks_completed == 1


# --------------------------------------------------------------------------- #
# Benchmark regression gate (mirrors the keyword gate) + pass@k
# --------------------------------------------------------------------------- #


def _bscore(name: str, *, solved: bool, proven: bool = False, tags=None, level: str = "1"):
    return BenchmarkScore(
        name=name,
        benchmark_id=name,
        tags=tags or ["web"],
        level=level,
        solved=solved,
        proven_solved=proven,
    )


def test_benchmark_baseline_round_trips() -> None:
    """A corpus re-scored against its own baseline shows no regression."""
    agg = aggregate_benchmarks([_bscore("a", solved=True, proven=True), _bscore("b", solved=False)])
    baseline = baseline_from_benchmark_scores(agg)
    assert compare_benchmarks_to_baseline(agg, baseline) == []


def test_compare_benchmarks_flags_overall_regression() -> None:
    baseline = baseline_from_benchmark_scores(
        aggregate_benchmarks([_bscore("a", solved=True), _bscore("b", solved=True)])
    )
    worse = aggregate_benchmarks([_bscore("a", solved=True), _bscore("b", solved=False)])
    assert any("solve_rate" in r for r in compare_benchmarks_to_baseline(worse, baseline))


def test_compare_benchmarks_flags_per_tag_regression() -> None:
    baseline = baseline_from_benchmark_scores(
        aggregate_benchmarks(
            [_bscore("a", solved=True, tags=["sqli"]), _bscore("b", solved=True, tags=["xss"])]
        )
    )
    worse = aggregate_benchmarks(
        [_bscore("a", solved=False, tags=["sqli"]), _bscore("b", solved=True, tags=["xss"])]
    )
    assert any("sqli" in r for r in compare_benchmarks_to_baseline(worse, baseline))


def test_aggregate_benchmarks_pass_at_k() -> None:
    """pass@1 = single-attempt solve-rate; pass@k credits a benchmark if ANY attempt solved."""
    single = aggregate_benchmarks([_bscore("a", solved=False)])
    assert single["pass_at_k"] is None  # no multi-attempt fixtures
    assert single["pass_at_1"] == 0.0
    s = _bscore("a", solved=False)
    s.attempts = [{"solved": False}, {"solved": True}]  # final missed, an earlier attempt solved
    agg = aggregate_benchmarks([s])
    assert agg["pass_at_k"] == 1.0


def test_replay_benchmark_gate_against_baseline_when_captured() -> None:
    """Deterministic benchmark gate: replay committed benchmark fixtures vs the committed
    baseline. Self-skips until both exist (suite stays green); PENTHOUND_REQUIRE_FIXTURES=1
    makes the missing gate FAIL loudly in CI once capture is expected."""
    have = DEFAULT_BENCHMARK_BASELINE.exists() and any(DEFAULT_BENCHMARK_FIXTURES.glob("*.json"))
    if not have:
        if os.environ.get("PENTHOUND_REQUIRE_FIXTURES"):
            pytest.fail(
                "PENTHOUND_REQUIRE_FIXTURES is set but no benchmark fixtures/baseline exist — "
                "commit penthound/evals/benchmark_fixtures/*.json then "
                "`python -m penthound.evaluation --capture-benchmarks`."
            )
        pytest.skip("no captured benchmark fixtures/baseline yet")
    agg = aggregate_benchmarks(replay_benchmarks())
    baseline = json.loads(DEFAULT_BENCHMARK_BASELINE.read_text(encoding="utf-8"))
    regressions = compare_benchmarks_to_baseline(agg, baseline)
    assert regressions == [], "\n".join(regressions)
