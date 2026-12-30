"""Tests for the per-endpoint auth-race triage tool + coverage metric."""

from __future__ import annotations

from penthound.tools.reporting.reporting_actions import (
    parse_race_candidates_xml,
    record_race_triage,
)


_CANDIDATES = """
<candidate>
  <endpoint>/api/redeem</endpoint>
  <method>post</method>
  <category>coupon</category>
  <priority>high</priority>
  <probed>true</probed>
  <result>2 concurrent successes vs 1 sequential</result>
</candidate>
<candidate>
  <endpoint>/account/reset/confirm</endpoint>
  <category>reset</category>
  <priority>high</priority>
  <probed>false</probed>
</candidate>
<candidate>
  <endpoint>/profile/theme</endpoint>
  <category>bogus-category</category>
  <priority>whatever</priority>
</candidate>
"""


def _tracer(tmp_path):
    from penthound.telemetry.tracer import Tracer

    t = Tracer("test-race-triage")
    t._run_dir = tmp_path  # avoid writing under penthound_runs/
    return t


# --------------------------------------------------------------------------- #
# parser
# --------------------------------------------------------------------------- #


def test_parse_race_candidates_normalizes_fields() -> None:
    parsed = parse_race_candidates_xml(_CANDIDATES)
    assert parsed is not None
    assert len(parsed) == 3
    first = parsed[0]
    assert first["endpoint"] == "/api/redeem"
    assert first["method"] == "POST"  # lowercased input upper-cased
    assert first["category"] == "coupon"
    assert first["priority"] == "high"
    assert first["probed"] is True
    # unknown category/priority and missing method normalize to defaults
    third = parsed[2]
    assert third["method"] == "POST"
    assert third["category"] == "other"
    assert third["priority"] == "medium"
    assert third["probed"] is False


def test_parse_race_candidates_requires_endpoint() -> None:
    assert parse_race_candidates_xml("<candidate><method>POST</method></candidate>") is None
    assert parse_race_candidates_xml("") is None
    assert parse_race_candidates_xml(None) is None


# --------------------------------------------------------------------------- #
# tool (tracer integration)
# --------------------------------------------------------------------------- #


def test_record_race_triage_computes_coverage_and_gaps(tmp_path) -> None:
    from penthound.telemetry.tracer import set_global_tracer

    t = _tracer(tmp_path)
    set_global_tracer(t)
    try:
        res = record_race_triage(candidates=_CANDIDATES, summary="from sitemap + BFLA")
    finally:
        set_global_tracer(None)

    assert res["success"] is True
    assert res["enumerated"] == 3
    assert res["probed"] == 1
    assert res["coverage"] == round(1 / 3, 3)
    # the one high-priority endpoint that was NOT probed is surfaced as a gap
    assert len(res["unprobed_high_priority"]) == 1
    assert res["unprobed_high_priority"][0]["endpoint"] == "/account/reset/confirm"
    assert "test these next" in res["message"]

    # persisted on the tracer and to disk, ranked high -> low
    assert len(t.race_triage) == 1
    triage = t.race_triage[0]
    assert triage["triage_id"] == "race-triage-0001"
    priorities = [c["priority"] for c in triage["candidates"]]
    assert priorities == sorted(priorities, key={"high": 0, "medium": 1, "low": 2}.get)
    assert (tmp_path / "race_triage.json").exists()


def test_record_race_triage_rejects_empty() -> None:
    from penthound.telemetry.tracer import set_global_tracer

    set_global_tracer(None)
    assert record_race_triage(candidates="")["success"] is False
    assert record_race_triage(candidates="<candidate></candidate>")["success"] is False


def test_record_race_triage_full_coverage_has_no_gaps(tmp_path) -> None:
    from penthound.telemetry.tracer import set_global_tracer

    t = _tracer(tmp_path)
    set_global_tracer(t)
    candidates = (
        "<candidate><endpoint>/a</endpoint><priority>high</priority><probed>true</probed></candidate>"
        "<candidate><endpoint>/b</endpoint><priority>medium</priority><probed>yes</probed></candidate>"
    )
    try:
        res = record_race_triage(candidates=candidates)
    finally:
        set_global_tracer(None)

    assert res["coverage"] == 1.0
    assert res["unprobed_high_priority"] == []
