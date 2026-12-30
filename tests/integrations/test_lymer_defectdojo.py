"""Tests for the Lymer -> DefectDojo push (P0/P1).

Hermetic: the DefectDojo HTTP client (`_request`) and the store are stubbed/temp, so no
network and no shared DB. Covers identity, field mapping, first-push import vs reimport,
the version + mass-closure guards, link caching, and degrade-on-error.
"""

from __future__ import annotations

import time
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
import requests

from lymer import api as lymer_api
from lymer import defectdojo as lymer_dd
from lymer.schemas import Threat, ThreatModelResult
from penthound.integrations.defectdojo import client as dd_client
from venery.store import Store


if TYPE_CHECKING:
    from pathlib import Path


def _threat(
    stable_id: str,
    title: str,
    *,
    component: str = "API",
    stride: str = "Tampering",
    severity: str = "high",
    cwe: list[str] | None = None,
    penthound_testable: bool = False,
    disputed: bool = False,
    dispute_reason: str = "",
) -> Threat:
    return Threat(
        stable_id=stable_id,
        title=title,
        component=component,
        stride=stride,  # type: ignore[arg-type]
        description="desc",
        severity=severity,  # type: ignore[arg-type]
        cwe=cwe or [],
        penthound_testable=penthound_testable,
        disputed=disputed,
        dispute_reason=dispute_reason,
    )


def _model(*threats: Threat, name: str = "Sys") -> ThreatModelResult:
    return ThreatModelResult(name=name, summary="s", threats=list(threats))


class _Resp:
    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    def json(self) -> dict[str, Any]:
        return self._data


@pytest.fixture(autouse=True)
def _clean_dd_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hermetic: clear any ambient DefectDojo env (e.g. loaded from ~/.penthound/cli-config.json
    at app startup) so these tests don't depend on the developer's local config or run order."""
    for key in (
        "LYMER_DEFECTDOJO_ENABLED",
        "LYMER_DEFECTDOJO_SYNC_SEVERITY",
        "LYMER_DEFECTDOJO_VERIFIED_ON_CONFIRM",
        "LYMER_DEFECTDOJO_MINIMUM_SEVERITY",
        "LYMER_DEFECTDOJO_PRODUCT_NAME",
        "LYMER_DEFECTDOJO_ENGAGEMENT_PREFIX",
        "LYMER_DEFECTDOJO_MASS_CLOSURE_RATIO",
        "PENTHOUND_DEFECTDOJO_URL",
        "PENTHOUND_DEFECTDOJO_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)


@pytest.fixture
def dd_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LYMER_DEFECTDOJO_ENABLED", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_URL", "https://dojo.example.com")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_API_KEY", "tok")


@pytest.fixture
def seeded(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Store:
    store = Store(tmp_path / "z.db")
    monkeypatch.setattr(lymer_dd, "store", store)
    monkeypatch.setattr(lymer_api, "store", store)
    return store


# --------------------------------------------------------------------------- #
# Identity and field mapping helpers
# --------------------------------------------------------------------------- #
def test_asset_key_and_uid_namespaced() -> None:
    k1 = lymer_dd.asset_key("repo", "https://github.com/a/b")
    k2 = lymer_dd.asset_key("repo", "https://github.com/a/c")
    assert k1 != k2
    assert lymer_dd.asset_key("repo", "https://github.com/a/b") == k1  # deterministic
    assert lymer_dd.unique_id(k1, "sid1") == f"lymer:v1:{k1}:sid1"


def test_threat_to_finding_maps_identity_and_fields() -> None:
    t = _threat("sid1", "SQLi in login", cwe=["CWE-89"], penthound_testable=True)
    f = lymer_dd.threat_to_finding(t, "abc123def456", "2026-07-27")
    assert f["unique_id_from_tool"] == "lymer:v1:abc123def456:sid1"
    assert f["vuln_id_from_tool"] == "sid1"
    assert f["severity"].lower() == "high"
    assert f["cwe"] == 89
    assert f["component_name"] == "API"
    assert "lymer" in f["tags"]
    assert "stride:tampering" in f["tags"]
    assert "penthound-testable" in f["tags"]
    # uid is embedded in the first description line (degraded-mode dedup safety).
    assert "lymer:v1:abc123def456:sid1" in f["description"]


def test_disputed_threat_is_tagged_and_noted() -> None:
    t = _threat("sid1", "weak", disputed=True, dispute_reason="generic boilerplate")
    f = lymer_dd.threat_to_finding(t, "k", "2026-07-27")
    assert "disputed" in f["tags"]
    assert "verifier-disputed" in f["description"]


def test_build_payload_has_type_and_findings() -> None:
    payload = lymer_dd.build_payload(
        _model(_threat("a", "x"), _threat("b", "y")), "k", "2026-07-27"
    )
    assert payload["type"] == "Lymer"
    assert len(payload["findings"]) == 2


# --------------------------------------------------------------------------- #
# Push orchestration
# --------------------------------------------------------------------------- #
def _capture_request(monkeypatch: pytest.MonkeyPatch, responses: dict[str, dict]) -> list[dict]:
    calls: list[dict] = []

    def fake_request(method, path, *, files=None, data=None, json_body=None, params=None):
        calls.append({"method": method, "path": path, "data": data})
        for key, body in responses.items():
            if key in path:
                return _Resp(body)
        return _Resp({})

    monkeypatch.setattr(lymer_dd, "_request", fake_request)
    return calls


def test_first_push_imports_and_caches_link(
    dd_env: None, seeded: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    model = _model(_threat("a", "x"))
    asset_id = lymer_api._persist_sync(model, "repo", "https://github.com/a/b")
    calls = _capture_request(monkeypatch, {"import-scan": {"test": 77}})

    lymer_dd.push_threat_model(model, asset_id)

    assert len(calls) == 1
    assert calls[0]["path"].endswith("/import-scan/")
    data = calls[0]["data"]
    akey = lymer_dd.asset_key("repo", "https://github.com/a/b")
    assert data["auto_create_context"] == "true"
    assert data["product_name"] == "Threat Models"
    assert data["service"] == akey
    assert data["close_old_findings"] == "false"  # first import never closes

    link = seeded.get_dojo_link(asset_id)
    assert link is not None
    assert link["test_id"] == 77
    assert link["last_pushed_version"] == 1
    assert link["last_pushed_count"] == 1
    assert link["last_pushed_severities"] == {"a": "high"}


def test_second_push_reimports_existing_test(
    dd_env: None, seeded: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    ident = "https://github.com/a/b"
    v1 = _model(_threat("a", "x"))
    asset_id = lymer_api._persist_sync(v1, "repo", ident)
    _capture_request(monkeypatch, {"import-scan": {"test": 77}})
    lymer_dd.push_threat_model(v1, asset_id)  # first push caches test 77

    # v2 adds a threat -> new stored version.
    v2 = _model(_threat("a", "x"), _threat("b", "y"))
    lymer_api._persist_sync(v2, "repo", ident)
    calls = _capture_request(monkeypatch, {"reimport-scan": {}})
    lymer_dd.push_threat_model(v2, asset_id)

    assert len(calls) == 1
    assert calls[0]["path"].endswith("/reimport-scan/")
    data = calls[0]["data"]
    assert data["test"] == "77"
    assert data["close_old_findings"] == "true"
    assert data["service"] == lymer_dd.asset_key("repo", ident)
    assert seeded.get_dojo_link(asset_id)["last_pushed_version"] == 2


def test_version_guard_skips_identical_repush(
    dd_env: None, seeded: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    model = _model(_threat("a", "x"))
    asset_id = lymer_api._persist_sync(model, "repo", "https://github.com/a/b")
    _capture_request(monkeypatch, {"import-scan": {"test": 77}})
    lymer_dd.push_threat_model(model, asset_id)  # version 1 pushed

    calls = _capture_request(monkeypatch, {"reimport-scan": {}})
    lymer_dd.push_threat_model(model, asset_id)  # no new version -> skip
    assert calls == []


def test_mass_closure_guard_skips_large_shrink(
    dd_env: None, seeded: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    ident = "https://github.com/a/b"
    big = _model(_threat("a", "1"), _threat("b", "2"), _threat("c", "3"), _threat("d", "4"))
    asset_id = lymer_api._persist_sync(big, "repo", ident)
    _capture_request(monkeypatch, {"import-scan": {"test": 77}})
    lymer_dd.push_threat_model(big, asset_id)  # last_count = 4

    tiny = _model(_threat("a", "1"))  # 1 < 0.5 * 4
    lymer_api._persist_sync(tiny, "repo", ident)
    calls = _capture_request(monkeypatch, {"reimport-scan": {}})
    lymer_dd.push_threat_model(tiny, asset_id)

    assert calls == []  # guard tripped
    assert seeded.get_dojo_link(asset_id)["last_pushed_version"] == 1  # not advanced


def test_push_noops_when_disabled(seeded: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    # The dd_env fixture is intentionally absent, so the enable flag stays unset (off).
    model = _model(_threat("a", "x"))
    asset_id = lymer_api._persist_sync(model, "repo", "https://github.com/a/b")
    calls = _capture_request(monkeypatch, {"import-scan": {"test": 77}})
    lymer_dd.push_threat_model(model, asset_id)
    assert calls == []


def test_push_degrades_on_request_error(
    dd_env: None, seeded: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    model = _model(_threat("a", "x"))
    asset_id = lymer_api._persist_sync(model, "repo", "https://github.com/a/b")

    def boom(*_a, **_k):
        raise requests.HTTPError(response=SimpleNamespace(status_code=500))

    monkeypatch.setattr(lymer_dd, "_request", boom)
    lymer_dd.push_threat_model(model, asset_id)  # must not raise

    assert seeded.get_dojo_link(asset_id) is None  # link not advanced on failure


def test_force_push_bypasses_version_guard(
    dd_env: None, seeded: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    model = _model(_threat("a", "x"))
    asset_id = lymer_api._persist_sync(model, "repo", "https://github.com/a/b")
    _capture_request(monkeypatch, {"import-scan": {"test": 77}})
    lymer_dd.push_threat_model(model, asset_id)  # v1 -> last_pushed_version 1

    calls = _capture_request(monkeypatch, {"reimport-scan": {}})
    lymer_dd.push_threat_model(model, asset_id, force=True)  # same version, but forced
    assert len(calls) == 1
    assert calls[0]["path"].endswith("/reimport-scan/")


def test_post_scan_resends_full_body_after_transient_retry(
    dd_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: the multipart file part must be immutable bytes, not a stream.

    A stream (io.BytesIO) is read to EOF on the first attempt, so when tenacity retries
    ``_request`` after a transient error the retry uploaded an EMPTY body — which DefectDojo
    rejected with HTTP 400 "Expecting value: line 1 column 1 (char 0)". This drives the real
    ``_post_scan`` -> real (retry-wrapped) ``_request`` with a fake session that fails once,
    and asserts the retried body is the full document.
    """
    bodies: list[bytes] = []

    def _read_file_content(files: dict[str, Any]) -> bytes:
        # Mirror how requests consumes the file part: .read() a stream, take bytes as-is.
        obj = files["file"][1]
        return obj.read() if hasattr(obj, "read") else obj

    class _FakeSession:
        def __init__(self) -> None:
            self.calls = 0

        def request(self, *args: Any, **kwargs: Any) -> SimpleNamespace:  # noqa: ARG002
            self.calls += 1
            bodies.append(_read_file_content(kwargs["files"]))
            if self.calls == 1:
                raise requests.Timeout("transient")  # retryable -> tenacity retries
            return SimpleNamespace(ok=True, status_code=201, json=lambda: {"test": 5})

    fake = _FakeSession()  # one shared session across retries, like the cached real one
    monkeypatch.setattr(dd_client, "_session", lambda: fake)
    # Neutralize tenacity's exponential backoff (it calls time.sleep at runtime) so the
    # test doesn't actually sleep between the failed attempt and the retry.
    monkeypatch.setattr(time, "sleep", lambda *_a, **_k: None)

    payload = lymer_dd.build_payload(_model(_threat("a", "x")), "akey", "2026-07-27")
    resp = lymer_dd._post_scan(
        "/api/v2/reimport-scan/", payload, {"scan_type": "Generic Findings Import"}
    )

    assert resp == {"test": 5}
    assert len(bodies) == 2, "expected one transient failure + one retry"
    assert bodies[1], "retry uploaded an EMPTY body (stream was exhausted)"
    assert bodies[0] == bodies[1], "retry must re-send the identical full document"
    assert b"Lymer" in bodies[1]


# --------------------------------------------------------------------------- #
# P2: analyst reconciliation back-channel
# --------------------------------------------------------------------------- #
def test_find_finding_by_uid_exact_match(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_pages(path, *, params=None):
        return [
            {"id": 1, "unique_id_from_tool": "other"},
            {"id": 2, "unique_id_from_tool": "lymer:v1:k:sid"},
        ]

    monkeypatch.setattr(lymer_dd, "_fetch_all_pages", fake_pages)
    found = lymer_dd.find_finding_by_uid("lymer:v1:k:sid")
    assert found is not None
    assert found["id"] == 2


def test_reconcile_severities_patches_when_analyst_untouched(
    dd_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _model(_threat("a", "x", severity="critical"))
    monkeypatch.setattr(
        lymer_dd,
        "find_finding_by_uid",
        lambda *_a, **_k: {"id": 9, "severity": "Medium", "tags": []},
    )
    patched: list[tuple[int, dict]] = []

    def _patch(fid: int, body: dict) -> bool:
        patched.append((fid, body))
        return True

    monkeypatch.setattr(lymer_dd, "patch_finding", _patch)
    n = lymer_dd.reconcile_severities(result, "k", {"a": "medium"})  # last=Medium, Dojo=Medium
    assert n == 1
    assert patched == [(9, {"severity": "Critical"})]


def test_reconcile_severities_tags_drift_when_analyst_changed(
    dd_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _model(_threat("a", "x", severity="critical"))
    monkeypatch.setattr(
        lymer_dd,
        "find_finding_by_uid",
        lambda *_a, **_k: {"id": 9, "severity": "High", "tags": ["lymer"]},
    )
    calls: list[tuple[int, dict]] = []

    def _patch(fid: int, body: dict) -> bool:
        calls.append((fid, body))
        return True

    monkeypatch.setattr(lymer_dd, "patch_finding", _patch)
    # Dojo shows High but we last pushed Medium -> analyst changed it: never clobber, tag drift.
    lymer_dd.reconcile_severities(result, "k", {"a": "medium"})
    assert calls == [(9, {"tags": ["lymer", "severity-drift"]})]


def test_reconcile_severities_noop_when_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LYMER_DEFECTDOJO_SYNC_SEVERITY", "0")
    called: list[int] = []
    monkeypatch.setattr(lymer_dd, "find_finding_by_uid", lambda *_a, **_k: called.append(1))
    n = lymer_dd.reconcile_severities(_model(_threat("a", "x", severity="high")), "k", {"a": "low"})
    assert n == 0
    assert called == []


def test_mark_verified_patches_when_found(dd_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        lymer_dd, "find_finding_by_uid", lambda *_a, **_k: {"id": 5, "verified": False}
    )
    body: dict[str, Any] = {}

    def _patch(fid: int, patch_body: dict) -> bool:
        body.update({"id": fid, **patch_body})
        return True

    monkeypatch.setattr(lymer_dd, "patch_finding", _patch)
    assert lymer_dd.mark_verified("repo", "https://r", "sid") is True
    assert body == {"id": 5, "verified": True}


def test_mark_verified_noop_when_already_verified(
    dd_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        lymer_dd, "find_finding_by_uid", lambda *_a, **_k: {"id": 5, "verified": True}
    )
    calls: list[int] = []
    monkeypatch.setattr(lymer_dd, "patch_finding", lambda *_a: calls.append(1))
    assert lymer_dd.mark_verified("repo", "https://r", "sid") is False
    assert calls == []
