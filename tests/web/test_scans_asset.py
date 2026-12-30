"""Asset-key derivation for the scan -> store sync.

A CI-triggered scan targets ``https://host/org/repo.git`` (the workflow appends
``.git`` to force repository classification for private repos), while the UI and
Lymer key the same repo by the plain ``https://host/org/repo``. Both must
resolve to ONE asset or the Lymer <-> Penthound correlation loop never joins.
"""

from __future__ import annotations

import sqlite3
import sys
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from fastapi.testclient import TestClient

from penthound.web.api import scans as scans_api
from penthound.web.api.scans import _normalize_repo_identifier, _scan_asset
from penthound.web.app import create_app
from venery import api as venery_api
from venery.store import Store


if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://github.com/org/repo.git", "https://github.com/org/repo"),
        ("https://github.com/org/repo", "https://github.com/org/repo"),
        ("https://github.com/org/repo.git/", "https://github.com/org/repo"),
        ("https://github.com/org/repo/", "https://github.com/org/repo"),
        ("  https://github.com/org/repo.git  ", "https://github.com/org/repo"),
        ("git@github.com:org/repo.git", "git@github.com:org/repo"),
    ],
)
def test_normalize_repo_identifier(raw: str, expected: str) -> None:
    assert _normalize_repo_identifier(raw) == expected


def _repo_detail(target_repo: str) -> dict:
    return {
        "run_name": "my-run",
        "scan_config": {
            "targets": [{"type": "repository", "details": {"target_repo": target_repo}}]
        },
    }


def test_scan_asset_repo_dotgit_and_plain_resolve_to_same_identifier() -> None:
    """The workflow's `.git` target and the UI's plain URL must key the same asset."""
    kind_g, ident_g, _ = _scan_asset(_repo_detail("https://github.com/org/repo.git"))
    kind_p, ident_p, _ = _scan_asset(_repo_detail("https://github.com/org/repo"))
    assert kind_g == kind_p == "repo"
    assert ident_g == ident_p == "https://github.com/org/repo"


def test_scan_asset_url_target_unchanged() -> None:
    detail = {
        "run_name": "r",
        "scan_config": {
            "targets": [
                {
                    "type": "web_application",
                    "details": {"target_url": "https://staging.example.com"},
                }
            ]
        },
    }
    kind, ident, _ = _scan_asset(detail)
    assert kind == "url"
    assert ident == "https://staging.example.com"


def test_scan_asset_no_targets_returns_none() -> None:
    assert _scan_asset({"scan_config": {"targets": []}}) is None


# ── syncing scans keeps finding history ──

_NOW = datetime.now(UTC)
# `venery.store` the attribute is the Store singleton; this is the module.
_store_module = sys.modules["venery.store"]

SQLI = {
    "title": "SQL injection in search",
    "severity": "critical",
    "cwe": "CWE-89",
    "endpoint": "/search",
    "method": "GET",
}
IDOR = {
    "title": "IDOR on orders",
    "severity": "high",
    "cwe": "CWE-639",
    "endpoint": "https://shop.example/orders",
    "method": "GET",
}


@pytest.fixture
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Store:
    store = Store(tmp_path / "v.db")
    monkeypatch.setattr(scans_api, "store", store)
    monkeypatch.setattr(venery_api, "store", store)
    return store


def _sync(name: str, findings: list[dict], *, hours: float, retests=None, **detail) -> dict:
    """Sync a scan that started ``hours`` from now; the same hours is the same start."""
    config: dict[str, Any] = {
        "targets": [
            {"type": "web_application", "details": {"target_url": "https://shop.example"}}
        ],
        **detail.pop("scan_config", {}),
    }
    start = (_NOW + timedelta(hours=hours)).isoformat()
    base = {"id": name, "run_name": name, "status": "completed", "start_time": start}
    return scans_api._sync_scan_to_store(
        {**base, **detail, "scan_config": config}, findings, retests
    )


def _by_title(store: Store) -> dict[str, Any]:
    return {f.title: f for f in store.list_findings(source="penthound")}


def _history(store: Store, finding_id: str) -> list[tuple[str, str | None]]:
    return [(e.detail or e.event, e.scan_id) for e in store.list_finding_events(finding_id)]


def test_scan_that_misses_findings_keeps_them(store: Store) -> None:
    _sync("s1", [SQLI, IDOR], hours=-3)
    before = _by_title(store)
    result = _sync("s2", [IDOR], hours=-2)

    after = _by_title(store)
    assert {t: (f.id, f.status) for t, f in after.items()} == {
        t: (f.id, "confirmed") for t, f in before.items()
    }
    assert result["not_seen"] == 1
    assert _history(store, after[SQLI["title"]].id) == [("seen", "s1"), ("not_seen", "s2")]
    assert _history(store, after[IDOR["title"]].id) == [("seen", "s1"), ("seen", "s2")]


@pytest.mark.parametrize(
    "detail", [{"status": "stopped"}, {"scan_config": {"diff_scope": {"active": True}}}]
)
def test_partial_scan_does_not_record_not_seen(store: Store, detail: dict) -> None:
    _sync("s1", [SQLI], hours=-3)
    assert _sync("s2", [], hours=-2, **detail)["not_seen"] == 0


def test_fixed_reopens_only_for_a_scan_started_later(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync("s1", [SQLI], hours=-3)
    fid = _by_title(store)[SQLI["title"]].id
    store.set_finding_status(fid, "fixed")

    # Same scan again, and another that began before the fix: neither is evidence.
    for name, hours in (("s1", -3), ("s2", -1)):
        assert _sync(name, [SQLI], hours=hours)["reopened"] == 0
        assert store.get_finding(fid).status == "fixed"

    assert _sync("s3", [SQLI], hours=1)["reopened"] == 1
    assert store.get_finding(fid).status == "confirmed"
    assert _history(store, fid)[-2:] == [("seen", "s3"), ("fixed → confirmed", "s3")]

    # Fixed again after s3: replaying s3 must not undo it, nor add to the history.
    monkeypatch.setattr(_store_module, "_now", (_NOW + timedelta(hours=2)).isoformat)
    store.set_finding_status(fid, "fixed")
    history = _history(store, fid)
    assert _sync("s3", [SQLI], hours=1)["reopened"] == 0
    assert store.get_finding(fid).status == "fixed"
    assert _history(store, fid) == history


@pytest.mark.parametrize("verdict", ["refuted", "mitigated"])
def test_dismissed_findings_stay_dismissed(store: Store, verdict: str) -> None:
    _sync("s1", [SQLI], hours=-3)
    fid = _by_title(store)[SQLI["title"]].id
    store.set_finding_status(fid, verdict)
    _sync("s2", [SQLI], hours=1)
    assert [(f.id, f.status) for f in store.list_findings()] == [(fid, verdict)]


def test_dismissed_finding_does_not_hide_a_different_one_at_the_same_place(store: Store) -> None:
    _sync("s1", [SQLI], hours=-3)
    store.set_finding_status(_by_title(store)[SQLI["title"]].id, "refuted")
    _sync("s2", [{**SQLI, "title": "Blind SQLi via sort"}], hours=1)
    assert _by_title(store)["Blind SQLi via sort"].status == "confirmed"


def test_reworded_finding_keeps_its_identity(store: Store) -> None:
    _sync("s1", [SQLI], hours=-3)
    fid = _by_title(store)[SQLI["title"]].id
    reworded = {**SQLI, "title": "SQLi in q", "endpoint": "https://shop.example/search?q=1"}
    _sync("s2", [reworded], hours=-2)
    assert [(f.id, f.title) for f in store.list_findings()] == [(fid, "SQLi in q")]


@pytest.mark.parametrize(
    "other",
    [
        {"method": "POST"},
        {"cwe": "CWE-79"},
        {"endpoint": "/login"},
        {"cwe": None},
    ],
)
def test_different_place_or_class_is_a_new_finding(store: Store, other: dict) -> None:
    _sync("s1", [SQLI], hours=-3)
    _sync("s2", [{**SQLI, "title": "Another bug", **other}], hours=-2)
    assert len(store.list_findings()) == 2


def test_ambiguous_rewording_is_not_merged(store: Store) -> None:
    _sync("s1", [SQLI], hours=-3)
    _sync("s2", [{**SQLI, "title": "via q"}, {**SQLI, "title": "via sort"}], hours=-2)
    assert len(store.list_findings()) == 3


def test_source_findings_match_on_file(store: Store) -> None:
    found = {"title": "Hardcoded key", "cwe": "CWE-798", "code_locations": [{"file": "a.py"}]}
    _sync("s1", [found], hours=-3)
    _sync("s2", [{**found, "title": "Secret in source"}], hours=-2)
    _sync("s3", [{**found, "title": "Other", "code_locations": [{"file": "b.py"}]}], hours=-1)
    assert sorted(_by_title(store)) == ["Other", "Secret in source"]


def test_older_scan_synced_late_does_not_overwrite(store: Store) -> None:
    _sync("new", [{**SQLI, "severity": "low"}], hours=-1)
    result = _sync("old", [SQLI], hours=-5)
    finding = _by_title(store)[SQLI["title"]]
    assert finding.severity == "low"
    assert _sync("older", [], hours=-9)["not_seen"] == result["not_seen"] == 0


def test_rerun_verdicts_reach_the_store(store: Store) -> None:
    xss = {"title": "XSS", "cwe": "CWE-79", "endpoint": "/x", "description": "full text"}
    _sync("parent", [SQLI, IDOR, xss], hours=-3)
    result = _sync(
        "rerun",
        [],
        hours=-2,
        retests=[
            ("fixed", SQLI),
            ("confirmed", {"title": "XSS", "cwe": "CWE-79", "endpoint": "/x"}),
            ("not_reproducible", IDOR),
        ],
    )
    found = _by_title(store)
    assert {t: f.status for t, f in found.items()} == {
        SQLI["title"]: "fixed",
        IDOR["title"]: "confirmed",
        "XSS": "confirmed",
    }
    assert found["XSS"].description == "full text"
    assert (result["fixed"], result["not_seen"]) == (1, 1)

    # A person disagrees; syncing the same rerun again must not override them.
    fid = found[SQLI["title"]].id
    store.set_finding_status(fid, "confirmed")
    _sync("rerun", [], hours=-2, retests=[("fixed", SQLI)])
    assert store.get_finding(fid).status == "confirmed"


def test_fixed_before_history_existed_is_respected(store: Store) -> None:
    _sync("s1", [SQLI], hours=-3)
    fid = _by_title(store)[SQLI["title"]].id
    store.set_finding_status(fid, "fixed")
    with sqlite3.connect(store._path()) as conn:
        conn.execute("DROP TABLE finding_events")
    upgraded = Store(store._path())
    scans_api.store = upgraded  # reverted by the fixture's monkeypatch
    _sync("s1", [SQLI], hours=-3)
    assert upgraded.get_finding(fid).status == "fixed"


def test_failed_sync_leaves_the_store_untouched(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sync("s1", [SQLI], hours=-3)
    before = store.list_findings()

    def boom(*_args: object) -> None:
        raise RuntimeError

    monkeypatch.setattr(_store_module, "_update_finding", boom)
    with pytest.raises(RuntimeError):
        _sync("s2", [IDOR, SQLI], hours=-2)
    assert store.list_findings() == before


def test_sync_and_history_over_http(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    start = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    target = {"type": "web_application", "details": {"target_url": "https://shop.example"}}
    detail = {
        "id": "child",
        "status": "completed",
        "start_time": start,
        "scan_config": {"targets": [target], "parent_run_id": "parent"},
    }
    _sync("parent", [SQLI], hours=-3)
    manager = scans_api.scan_manager
    monkeypatch.setattr(manager, "get_scan", lambda _id: detail)
    monkeypatch.setattr(manager, "get_findings", lambda i: [SQLI | {"id": "v1"}] * (i == "parent"))
    monkeypatch.setattr(
        manager,
        "get_prior_validations",
        lambda _id: {
            "prior_findings": [{"id": "v1", "title": SQLI["title"]}],
            "validations": {"v1": {"status": "fixed"}},
        },
    )
    client = TestClient(create_app())
    assert client.post("/api/scans/child/sync-findings").json()["fixed"] == 1

    fid = _by_title(store)[SQLI["title"]].id
    client.patch(f"/api/findings/{fid}", json={"status": "open"})
    events = client.get(f"/api/findings/{fid}/history").json()
    assert [(e["event"], e["detail"], e["scan_id"]) for e in events] == [
        ("seen", "", "parent"),
        ("status", "confirmed → fixed", "child"),
        ("status", "fixed → open", None),
    ]
    assert client.get("/api/findings/nope/history").status_code == 404
