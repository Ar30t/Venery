"""Tests for Lymer non-destructive persistence (Phase 4): status carry-over
across re-models + versioned snapshots. Uses a temp store, no LLM."""

from __future__ import annotations

from typing import TYPE_CHECKING

from lymer import api as lymer_api
from lymer.schemas import Threat, ThreatModelResult
from penthound.telemetry.tracer import Tracer
from penthound.web.api import scans as scans_api
from penthound.web.services.scan_manager import ScanManager, ScanRecord
from venery.correlate import correlate
from venery.models import Finding
from venery.store import Store


if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def _t(stable_id: str, title: str, severity: str = "medium") -> Threat:
    return Threat(
        stable_id=stable_id,
        title=title,
        component="API",
        stride="Tampering",
        description="d",
        severity=severity,  # type: ignore[arg-type]
    )


def _model(*threats: Threat) -> ThreatModelResult:
    return ThreatModelResult(name="Sys", summary="s", threats=list(threats))


def test_persist_carries_status_forward_and_versions(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = Store(tmp_path / "z.db")
    monkeypatch.setattr(lymer_api, "store", store)

    asset_id = lymer_api._persist_sync(_model(_t("x", "SQLi"), _t("y", "XSS")), "system", "Sys")
    findings = {
        f.metadata["stable_id"]: f for f in store.list_findings(asset_id=asset_id, source="lymer")
    }
    assert findings["x"].status == "predicted"

    # An operator confirms threat x.
    store.set_finding_status(findings["x"].id, "confirmed")

    # Re-model: x survives (reworded, same stable_id), y is gone, z is new.
    remodel = _model(_t("x", "SQL injection (reworded)"), _t("z", "SSRF"))
    lymer_api._persist_sync(remodel, "system", "Sys")
    after = {
        f.metadata["stable_id"]: f for f in store.list_findings(asset_id=asset_id, source="lymer")
    }
    assert set(after) == {"x", "z"}  # y dropped, z added
    assert after["x"].status == "confirmed"  # human verdict carried forward, not reset
    assert after["z"].status == "predicted"  # genuinely new threat

    # Two snapshots recorded (the content changed between runs).
    assert [v["version"] for v in store.list_threat_model_versions(asset_id)] == [2, 1]


def test_persist_flags_rerated_threat_for_review(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = Store(tmp_path / "z.db")
    monkeypatch.setattr(lymer_api, "store", store)

    asset_id = lymer_api._persist_sync(_model(_t("x", "Esc", severity="low")), "system", "S")
    finding = store.list_findings(asset_id=asset_id, source="lymer")[0]
    store.set_finding_status(finding.id, "confirmed")

    # Same threat (stable_id) re-rated low -> critical on the next run.
    lymer_api._persist_sync(_model(_t("x", "Esc", severity="critical")), "system", "S")
    after = store.list_findings(asset_id=asset_id, source="lymer")[0]
    assert after.status == "confirmed"  # verdict preserved
    assert after.severity == "critical"  # new severity applied
    assert after.metadata.get("needs_review") is True  # but flagged for re-review
    assert after.metadata.get("prior_severity") == "low"


def test_persist_retires_triaged_vanished_threat_instead_of_deleting(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = Store(tmp_path / "z.db")
    monkeypatch.setattr(lymer_api, "store", store)

    asset_id = lymer_api._persist_sync(_model(_t("x", "SQLi"), _t("y", "XSS")), "system", "Sys")
    findings = {
        f.metadata["stable_id"]: f for f in store.list_findings(asset_id=asset_id, source="lymer")
    }
    # An operator confirms y; x is left untouched (still "predicted").
    store.set_finding_status(findings["y"].id, "confirmed")

    # Re-model: BOTH x and y vanish (the non-deterministic generator didn't re-emit
    # them), z is new.
    lymer_api._persist_sync(_model(_t("z", "SSRF")), "system", "Sys")
    after = {
        f.metadata["stable_id"]: f for f in store.list_findings(asset_id=asset_id, source="lymer")
    }
    # x (never triaged) drops; y (triaged) is RETAINED, not silently deleted.
    assert set(after) == {"y", "z"}
    assert after["y"].status == "retired-pending-review"
    assert after["y"].metadata.get("retired_pending_review") is True
    assert after["y"].metadata.get("retired_from_status") == "confirmed"
    assert after["z"].status == "predicted"


def test_persist_unretires_a_reappearing_threat(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = Store(tmp_path / "z.db")
    monkeypatch.setattr(lymer_api, "store", store)

    asset_id = lymer_api._persist_sync(_model(_t("y", "XSS")), "system", "Sys")
    y = store.list_findings(asset_id=asset_id, source="lymer")[0]
    store.set_finding_status(y.id, "mitigated")

    # y vanishes -> retired-pending-review; then reappears on a later run.
    lymer_api._persist_sync(_model(_t("z", "SSRF")), "system", "Sys")
    lymer_api._persist_sync(_model(_t("y", "XSS"), _t("z", "SSRF")), "system", "Sys")
    after = {
        f.metadata["stable_id"]: f for f in store.list_findings(asset_id=asset_id, source="lymer")
    }
    # Its pre-retirement verdict is restored, and the retirement marker is cleared.
    assert after["y"].status == "mitigated"
    assert after["y"].metadata.get("retired_pending_review") is not True


# --------------------------------------------------------------------------- #
# P4a: activate correlate()'s deterministic tier by hydrating Finding.stable_id
# --------------------------------------------------------------------------- #
def test_persisted_findings_hydrate_stable_id(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = Store(tmp_path / "z.db")
    monkeypatch.setattr(lymer_api, "store", store)
    asset_id = lymer_api._persist_sync(_model(_t("abc123", "SQLi")), "system", "Sys")
    finding = store.list_findings(asset_id=asset_id, source="lymer")[0]
    # stable_id is hydrated from metadata onto Finding.stable_id (was None pre-P4a).
    assert finding.stable_id == "abc123"
    assert finding.metadata["stable_id"] == "abc123"


def test_store_to_correlate_matches_by_hydrated_stable_id(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = Store(tmp_path / "z.db")
    monkeypatch.setattr(lymer_api, "store", store)
    asset_id = lymer_api._persist_sync(_model(_t("shared-id", "register entry")), "system", "Sys")
    predicted = store.list_findings(asset_id=asset_id, source="lymer")
    # Exercises the store->correlate HYDRATION seam: a confirmed finding sharing ONLY the
    # stable_id (disjoint title, no cwe|endpoint, no keyword overlap) matches via the
    # deterministic tier — which returns [] if _row_to_finding didn't hydrate stable_id.
    # (The real penthound->lymer join stays dormant until the deferred P4b seed STAMPS
    # the Lymer stable_id onto the confirmed finding — penthound computes a different hash.)
    confirmed = [Finding(id="c1", title="wholly unrelated words", stable_id="shared-id")]
    assert correlate(predicted, confirmed) == [predicted[0].id]


# --------------------------------------------------------------------------- #
# P4b: Penthound seed stamps the Lymer stable_id onto a confirmed finding
# --------------------------------------------------------------------------- #
def test_seeded_scan_stamps_echoed_stable_id_and_closes_the_loop(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = Store(tmp_path / "z.db")
    monkeypatch.setattr(lymer_api, "store", store)
    monkeypatch.setattr(scans_api, "store", store)

    # Lymer predicted a threat for this target (keyword-free title so ONLY the
    # deterministic tier can close the loop — proving the stamp, not keyword overlap).
    lymer_api._persist_sync(
        _model(_t("seed-42", "register drift")), "url", "https://app.example.com"
    )

    # A Penthound scan seeded with that threat confirms a finding that ECHOES its [#seed-42] tag.
    detail = {
        "run_name": "s",
        "scan_config": {
            "targets": [{"type": "url", "original": "https://app.example.com"}],
            "seed_threats": [
                {
                    "stable_id": "seed-42",
                    "title": "register drift",
                    "component": "API",
                    "stride": "Tampering",
                    "severity": "medium",
                }
            ],
        },
    }
    findings = [
        {
            "title": "unrelated finding wording",
            "severity": "medium",
            "description": "confirms the seeded threat [#seed-42] here",
        }
    ]
    result = scans_api._sync_scan_to_store(detail, findings)

    # The confirmed finding was stamped with the echoed id...
    penthound = store.list_findings(asset_id=result["asset_id"], source="penthound")
    assert penthound[0].stable_id == "seed-42"
    # ...so correlate joined predicted<->confirmed by id (not keyword) and confirmed it.
    assert result["confirmed_threats"] == 1
    predicted = store.list_findings(asset_id=result["asset_id"], source="lymer")
    assert predicted[0].status == "confirmed"


def test_seeded_scan_without_echo_does_not_stamp_but_keyword_still_confirms(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = Store(tmp_path / "z.db")
    monkeypatch.setattr(lymer_api, "store", store)
    monkeypatch.setattr(scans_api, "store", store)
    # A predicted threat whose vuln-class keywords overlap the finding, on the same target.
    lymer_api._persist_sync(
        _model(_t("seed-99", "SQL injection risk")), "url", "https://app.example.com"
    )
    detail = {
        "run_name": "s",
        "scan_config": {
            "targets": [{"type": "url", "original": "https://app.example.com"}],
            "seed_threats": [
                {
                    "stable_id": "seed-99",
                    "title": "SQL injection risk",
                    "component": "API",
                    "stride": "Tampering",
                    "severity": "high",
                }
            ],
        },
    }
    # Finding does NOT echo [#seed-99] -> not stamped; but keyword overlap still confirms,
    # proving a present-but-unmatched seed doesn't suppress correlate's fallback tier.
    findings = [
        {
            "title": "SQL injection in /login",
            "severity": "high",
            "description": "union-based, no tag",
        }
    ]
    result = scans_api._sync_scan_to_store(detail, findings)
    penthound = store.list_findings(asset_id=result["asset_id"], source="penthound")
    assert penthound[0].stable_id is None  # no echo -> no stamp
    assert result["confirmed_threats"] == 1  # keyword tier still closed the loop


def test_get_scan_surfaces_seed_threats_in_scan_config() -> None:
    # The Lymer seed (P4b) must survive start_scan -> tracer.set_scan_config ->
    # get_scan so _sync_scan_to_store can read detail["scan_config"]["seed_threats"] — the
    # cross-layer hop the hermetic stamping tests build a detail dict by hand for.
    manager = ScanManager()
    tracer = Tracer("seeded-run")
    tracer.set_scan_config(
        {
            "scan_id": "seeded-run",
            "targets": [{"type": "url", "original": "https://app.example.com"}],
            "seed_threats": [
                {
                    "stable_id": "seed-1",
                    "title": "t",
                    "component": "c",
                    "stride": "Spoofing",
                    "severity": "high",
                }
            ],
        }
    )
    manager._scans["seeded-run"] = ScanRecord(
        scan_id="seeded-run", run_name="seeded-run", status="running", tracer=tracer
    )
    detail = manager.get_scan("seeded-run")
    assert detail is not None
    assert detail["scan_config"]["seed_threats"][0]["stable_id"] == "seed-1"
