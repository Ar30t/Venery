"""Tests for the Lymer reconciliation verifier (Phase 6).

Fully hermetic — the LLM (litellm.acompletion / reconcile._reconcile_llm) is stubbed, so
no live model runs. Covers the pure apply logic (remap / flag / drop / collision guards),
the degrade-safe LLM wrapper, and end-to-end triage carry-over across a reworded re-model.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING

from lymer import api as lymer_api
from lymer import engine as ot_engine
from lymer import reconcile as ot_reconcile
from lymer.schemas import Threat, ThreatModelResult
from venery.store import Store


if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def _cfg() -> object:
    return SimpleNamespace(
        litellm_model="anthropic/claude-x",
        canonical_model="claude-x",
        timeout=300,
        api_key="",
        api_base="",
        enable_prompt_caching=True,
    )


def _fake_resp(content: str) -> object:
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=content))])


def _threat(
    stable_id: str,
    title: str,
    *,
    component: str = "API",
    stride: str = "Tampering",
    severity: str = "medium",
    description: str = "d",
) -> Threat:
    return Threat(
        stable_id=stable_id,
        title=title,
        component=component,
        stride=stride,  # type: ignore[arg-type]
        description=description,
        severity=severity,  # type: ignore[arg-type]
    )


def _model(*threats: Threat) -> ThreatModelResult:
    return ThreatModelResult(name="Sys", summary="s", threats=list(threats))


def _finding(
    *,
    title: str = "Prior",
    component: str = "API",
    stride: str = "Tampering",
    severity: str = "medium",
    status: str = "predicted",
    description: str = "d",
) -> object:
    return SimpleNamespace(
        title=title,
        category=stride,
        severity=severity,
        status=status,
        description=description,
        metadata={"component": component},
    )


# --------------------------------------------------------------------------- #
# _apply — pure, deterministic given the verdicts
# --------------------------------------------------------------------------- #
def test_apply_remaps_reworded_duplicate_onto_prior_id() -> None:
    t = _threat("newhash", "SQL injection (reworded)")
    result = _model(t)
    prior = {"old1": _finding()}
    report = ot_reconcile._apply(
        result,
        prior,
        [t],
        [{"index": 0, "same_as": "old1", "is_threat": True, "reason": ""}],
        drop_invalid=False,
    )
    assert t.stable_id == "old1"  # identity remapped so triage/diff carry over
    assert t.merged_from == "newhash"  # provenance of the pre-remap id
    assert report.merged == 1
    assert report.new == 0
    assert result.model_quality["reconciled_merges"] == 1


def test_apply_keeps_genuinely_new_threat() -> None:
    t = _threat("newhash", "Brand-new SSRF")
    result = _model(t)
    report = ot_reconcile._apply(
        result,
        {"old1": _finding()},
        [t],
        [{"index": 0, "same_as": "", "is_threat": True, "reason": ""}],
        drop_invalid=False,
    )
    assert t.stable_id == "newhash"
    assert t.merged_from == ""
    assert report.merged == 0
    assert report.new == 1


def test_apply_flags_disputed_but_keeps_by_default() -> None:
    t = _threat("n1", "weak boilerplate")
    result = _model(t)
    report = ot_reconcile._apply(
        result,
        {"old1": _finding()},
        [t],
        [{"index": 0, "same_as": "", "is_threat": False, "reason": "generic boilerplate"}],
        drop_invalid=False,
    )
    assert t.disputed is True
    assert "generic" in t.dispute_reason
    assert t in result.threats  # recall-first: flagged, not removed
    assert report.disputed == 1
    assert report.dropped == 0


def test_apply_drops_disputed_when_flag_on() -> None:
    bad = _threat("n1", "weak")
    good = _threat("n2", "real")
    result = _model(bad, good)
    report = ot_reconcile._apply(
        result,
        {"o": _finding()},
        [bad, good],
        [
            {"index": 0, "same_as": "", "is_threat": False, "reason": "x"},
            {"index": 1, "same_as": "", "is_threat": True, "reason": ""},
        ],
        drop_invalid=True,
    )
    ids = {t.stable_id for t in result.threats}
    assert ids == {"n2"}  # disputed one removed
    assert report.dropped == 1


def test_apply_ignores_same_as_pointing_at_unknown_prior_id() -> None:
    t = _threat("n1", "x")
    result = _model(t)
    ot_reconcile._apply(
        result,
        {"old1": _finding()},
        [t],
        [{"index": 0, "same_as": "ghost", "is_threat": True, "reason": ""}],
        drop_invalid=False,
    )
    assert t.stable_id == "n1"  # unknown prior id -> no remap


def test_apply_prevents_two_new_threats_claiming_one_prior_id() -> None:
    a = _threat("a", "A")
    b = _threat("b", "B")
    result = _model(a, b)
    report = ot_reconcile._apply(
        result,
        {"old1": _finding()},
        [a, b],
        [
            {"index": 0, "same_as": "old1", "is_threat": True, "reason": ""},
            {"index": 1, "same_as": "old1", "is_threat": True, "reason": ""},
        ],
        drop_invalid=False,
    )
    remapped = [t for t in (a, b) if t.stable_id == "old1"]
    assert len(remapped) == 1  # a prior id can be claimed at most once
    assert report.merged == 1
    assert len({t.stable_id for t in result.threats}) == 2  # no id collision left


# --------------------------------------------------------------------------- #
# reconcile_identities — orchestration + degrade-safety
# --------------------------------------------------------------------------- #
async def test_reconcile_noop_when_every_threat_exact_matches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    t = _threat("old1", "unchanged")
    result = _model(t)
    calls = {"n": 0}

    async def fake_llm(_user: str, _cfg: object) -> str:
        calls["n"] += 1
        return "{}"

    monkeypatch.setattr(ot_reconcile, "_reconcile_llm", fake_llm)
    report = await ot_reconcile.reconcile_identities(result, {"old1": _finding()}, "SRC", _cfg())
    assert calls["n"] == 0  # no residual -> no LLM call
    assert report.merged == 0


async def test_reconcile_degrades_on_llm_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    t = _threat("n1", "reworded")
    result = _model(t)

    async def boom(_user: str, _cfg: object) -> str:
        raise RuntimeError("llm down")

    monkeypatch.setattr(ot_reconcile, "_reconcile_llm", boom)
    report = await ot_reconcile.reconcile_identities(result, {"old1": _finding()}, "SRC", _cfg())
    assert t.stable_id == "n1"  # register untouched
    assert report.merged == 0
    assert report.disputed == 0


async def test_reconcile_identities_remaps_via_verifier(monkeypatch: pytest.MonkeyPatch) -> None:
    t = _threat("n1", "Unsanitized auth query allows SQLi", stride="Tampering", severity="high")
    result = _model(t)
    prior = {"old1": _finding(title="SQLi in login", severity="high", status="confirmed")}
    canned = (
        '{"reconciliations": [{"index": 0, "same_as": "old1", '
        '"is_threat": true, "reason": "same weakness on API"}]}'
    )

    async def fake_llm(_user: str, _cfg: object) -> str:
        return canned

    monkeypatch.setattr(ot_reconcile, "_reconcile_llm", fake_llm)
    report = await ot_reconcile.reconcile_identities(result, prior, "SQLi context", _cfg())
    assert t.stable_id == "old1"
    assert t.merged_from == "n1"
    assert report.merged == 1


async def test_reconcile_llm_wrapper_assembles_call(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ot_engine, "_model_supports", lambda *_: False)
    seen: dict[str, object] = {}

    async def fake_acompletion(**kwargs: object) -> object:
        seen["messages"] = kwargs["messages"]
        return _fake_resp('{"reconciliations": []}')

    monkeypatch.setattr(ot_reconcile.litellm, "acompletion", fake_acompletion)
    out = await ot_reconcile._reconcile_llm("USER_CONTENT", _cfg())
    assert '"reconciliations"' in out
    messages = seen["messages"]
    assert messages[1]["content"] == "USER_CONTENT"  # type: ignore[index]


# --------------------------------------------------------------------------- #
# End-to-end: a reworded re-model carries triage instead of churning
# --------------------------------------------------------------------------- #
def test_reconcile_then_persist_carries_triage_across_reword(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = Store(tmp_path / "z.db")
    monkeypatch.setattr(lymer_api, "store", store)

    # v1: one threat, operator confirms it.
    lymer_api._persist_sync(
        _model(_threat("old1", "SQLi in login", severity="high")), "system", "Sys"
    )
    asset = store.find_asset("system", "Sys")
    assert asset is not None
    before = {f.metadata["stable_id"]: f for f in store.list_findings(asset_id=asset.id)}
    store.set_finding_status(before["old1"].id, "confirmed")

    # v2: the SAME threat, reworded -> a fresh stable_id the hash can't match.
    reworded = _threat("new9", "Unsanitized auth query allows SQL injection", severity="high")
    v2 = _model(reworded)
    prior = lymer_api._load_prior_findings("system", "Sys")
    # Simulate the verifier judging new9 == old1 (LLM stubbed out entirely).
    ot_reconcile._apply(
        v2,
        prior,
        [reworded],
        [{"index": 0, "same_as": "old1", "is_threat": True, "reason": "same"}],
        drop_invalid=False,
    )
    lymer_api._persist_sync(v2, "system", "Sys")

    after = {f.metadata["stable_id"]: f for f in store.list_findings(asset_id=asset.id)}
    assert set(after) == {"old1"}  # no churn: not removed+re-added under a new id
    assert after["old1"].status == "confirmed"  # human verdict survived the reword
    assert after["old1"].metadata.get("merged_from") == "new9"  # provenance recorded
