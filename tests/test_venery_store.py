"""Tests for the shared Venery Asset/Finding store."""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING

import pytest

from venery.store import Store


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def store(tmp_path: Path) -> Store:
    return Store(tmp_path / "venery.db")


def test_upsert_asset_is_idempotent_by_identity(store: Store) -> None:
    a1 = store.upsert_asset("repo", "github.com/acme/api", name="Acme API")
    a2 = store.upsert_asset("repo", "github.com/acme/api", name="Acme API v2")
    assert a1.id == a2.id
    assert len(store.list_assets()) == 1
    assert store.get_asset(a1.id).name == "Acme API v2"


def test_add_and_filter_findings(store: Store) -> None:
    asset = store.upsert_asset("repo", "github.com/acme/api")
    store.add_finding("SQLi", source="penthound", asset_id=asset.id, severity="high")
    store.add_finding("No limits", source="hardlimits", asset_id=asset.id, severity="medium")
    store.add_finding("Spoofing", source="lymer", asset_id=asset.id, status="predicted")

    assert len(store.list_findings(asset_id=asset.id)) == 3
    assert len(store.list_findings(source="penthound")) == 1
    assert len(store.list_findings(severity="high")) == 1
    assert len(store.list_findings(status="predicted")) == 1


def test_metadata_round_trips(store: Store) -> None:
    asset = store.upsert_asset("system", "billing", metadata={"env": "prod"})
    assert store.get_asset(asset.id).metadata == {"env": "prod"}
    f = store.add_finding(
        "IDOR", source="penthound", asset_id=asset.id, metadata={"cwe": "CWE-639", "n": 2}
    )
    assert store.get_finding(f.id).metadata == {"cwe": "CWE-639", "n": 2}


def test_set_finding_status(store: Store) -> None:
    asset = store.upsert_asset("system", "billing")
    f = store.add_finding("Spoofing", source="lymer", asset_id=asset.id, status="predicted")
    updated = store.set_finding_status(f.id, "confirmed")
    assert updated is not None
    assert updated.status == "confirmed"
    assert store.get_finding(f.id).status == "confirmed"


def test_delete_findings_snapshot_replace(store: Store) -> None:
    asset = store.upsert_asset("system", "billing")
    store.add_finding("a", source="lymer", asset_id=asset.id)
    store.add_finding("b", source="lymer", asset_id=asset.id)
    store.add_finding("keep", source="penthound", asset_id=asset.id)

    removed = store.delete_findings(asset_id=asset.id, source="lymer")
    assert removed == 2
    remaining = store.list_findings(asset_id=asset.id)
    assert len(remaining) == 1
    assert remaining[0].source == "penthound"


def test_delete_asset_cascades_findings(store: Store) -> None:
    asset = store.upsert_asset("system", "billing")
    store.add_finding("x", source="penthound", asset_id=asset.id)
    assert store.delete_asset(asset.id) is True
    assert store.get_asset(asset.id) is None
    assert store.list_findings(asset_id=asset.id) == []


def test_clear_all_wipes_findings_and_assets(store: Store) -> None:
    asset = store.upsert_asset("system", "billing")
    store.add_finding("a", source="lymer", asset_id=asset.id)
    store.add_finding("b", source="penthound", asset_id=asset.id)
    store.add_threat_model(asset.id, '{"name": "billing"}')
    store.upsert_asset("repo", "github.com/acme/api")

    counts = store.clear_all()
    assert counts == {"findings": 2, "threat_models": 1, "assets": 2}
    assert store.list_findings() == []
    assert store.list_assets() == []


def test_clear_all_on_empty_store_returns_zero(store: Store) -> None:
    assert store.clear_all() == {"findings": 0, "threat_models": 0, "assets": 0}


def test_missing_lookups_return_none(store: Store) -> None:
    assert store.get_asset("nope") is None
    assert store.get_finding("nope") is None
    assert store.set_finding_status("nope", "open") is None
    assert store.delete_asset("nope") is False


# ---- Threat-model version history (Phase 4) ----------------------------- #
def test_threat_model_versions_increment_and_dedupe(store: Store) -> None:
    asset = store.upsert_asset("system", "Sys")
    assert store.add_threat_model(asset.id, '{"name": "Sys", "v": 1}') == 1
    # Identical content -> no new version (history records real changes only).
    assert store.add_threat_model(asset.id, '{"name": "Sys", "v": 1}') == 1
    # Changed content -> next version.
    assert store.add_threat_model(asset.id, '{"name": "Sys", "v": 2}') == 2

    versions = store.list_threat_model_versions(asset.id)
    assert [v["version"] for v in versions] == [2, 1]  # newest first


def test_get_threat_model_returns_latest_or_specific(store: Store) -> None:
    asset = store.upsert_asset("system", "Sys")
    store.add_threat_model(asset.id, '{"name": "Sys", "v": 1}')
    store.add_threat_model(asset.id, '{"name": "Sys", "v": 2}')

    latest = store.get_threat_model(asset.id)
    assert latest is not None
    assert latest["version"] == 2
    assert latest["model"] == {"name": "Sys", "v": 2}

    first = store.get_threat_model(asset.id, version=1)
    assert first is not None
    assert first["model"]["v"] == 1

    assert store.get_threat_model("nope") is None
    assert store.list_threat_model_versions("nope") == []


def test_list_threat_model_assets(store: Store) -> None:
    # A: two model versions + a mix of finding statuses.
    a = store.upsert_asset("system", "billing", name="Billing")
    store.add_threat_model(a.id, '{"name": "Billing", "v": 1}')
    store.add_threat_model(a.id, '{"name": "Billing", "v": 2}')
    store.add_finding("t1", source="lymer", asset_id=a.id, status="predicted")
    store.add_finding("t2", source="lymer", asset_id=a.id, status="confirmed")
    # Retired threats and non-lymer findings must NOT inflate the count.
    store.add_finding("t3", source="lymer", asset_id=a.id, status="retired-pending-review")
    store.add_finding("scan", source="penthound", asset_id=a.id, status="open")

    # B: one model, no findings.
    b = store.upsert_asset("repo", "github.com/acme/api", name="Acme API")
    store.add_threat_model(b.id, '{"name": "Acme API"}')

    # C: an asset with findings but NO threat model — must be excluded.
    c = store.upsert_asset("system", "no-model")
    store.add_finding("x", source="lymer", asset_id=c.id, status="predicted")

    rows = store.list_threat_model_assets()
    by_id = {r["asset_id"]: r for r in rows}
    assert set(by_id) == {a.id, b.id}  # C excluded (no threat model)

    assert by_id[a.id]["threats"] == 2  # predicted + confirmed; retired & penthound excluded
    assert by_id[a.id]["versions"] == 2
    assert by_id[a.id]["latest_version"] == 2
    assert by_id[a.id]["name"] == "Billing"
    assert by_id[a.id]["kind"] == "system"

    assert by_id[b.id]["threats"] == 0
    assert by_id[b.id]["versions"] == 1

    # Most-recently-modeled first (B was modeled after A).
    assert rows[0]["last_modeled_at"] >= rows[1]["last_modeled_at"]


# ---- Code-context cache -------------------------------------------------- #
def test_code_context_cache_round_trip(store: Store) -> None:
    assert store.get_code_context("k1") is None  # miss
    store.put_code_context("k1", "DIGEST-A", owner="o", repo="r", tree_sha="sha1")
    assert store.get_code_context("k1") == "DIGEST-A"
    # Idempotent re-put by key (e.g. content unchanged) overwrites/refreshes.
    store.put_code_context("k1", "DIGEST-A2", owner="o", repo="r", tree_sha="sha1")
    assert store.get_code_context("k1") == "DIGEST-A2"


def test_code_context_cache_evicts_oldest(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    # venery/__init__ re-exports the `store` singleton, which shadows the
    # submodule as a package attribute — so target the real submodule via sys.modules.
    mod = sys.modules["venery.store"]
    monkeypatch.setattr(mod, "_CODE_CACHE_MAX_ROWS", 3)
    # Stamp strictly-increasing timestamps so eviction order is deterministic
    # (created_at ties are otherwise possible within one microsecond).
    seq = [0]

    def fake_now() -> str:
        seq[0] += 1
        return f"2026-07-17T00:00:{seq[0]:02d}+00:00"

    monkeypatch.setattr(mod, "_now", fake_now)
    for i in range(5):
        store.put_code_context(f"k{i}", f"D{i}")
    # Only the 3 newest survive the cap.
    assert store.get_code_context("k0") is None
    assert store.get_code_context("k1") is None
    assert store.get_code_context("k2") == "D2"
    assert store.get_code_context("k4") == "D4"
