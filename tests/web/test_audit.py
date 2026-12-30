"""Phase A audit trail: state-changing requests + denials are logged, attributed."""

from __future__ import annotations

import json
import logging
import os

import pytest
from fastapi.testclient import TestClient

from penthound.web.app import create_app
from penthound.web.auth import audit
from penthound.web.auth.api_keys import api_key_store
from penthound.web.auth.roles import role_store


ADMIN_KEY = "audit-admin-key"

_OIDC_ENV = (
    "PENTHOUND_OIDC_ISSUER",
    "PENTHOUND_OIDC_CLIENT_ID",
    "PENTHOUND_OIDC_AUDIENCE",
    "PENTHOUND_OIDC_JWKS_URL",
    "PENTHOUND_OIDC_ROLES_CLAIM",
    "PENTHOUND_OIDC_ALGORITHMS",
    "PENTHOUND_OIDC_GROUP_ROLES",
    "PENTHOUND_OIDC_DEFAULT_ROLE",
)


@pytest.fixture(autouse=True)
def _configured(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(role_store, "_path", tmp_path / "roles.json")
    monkeypatch.setattr(api_key_store, "_path", tmp_path / "keys.json")
    monkeypatch.setenv("PENTHOUND_ADMIN_API_KEY", ADMIN_KEY)  # auth configured → audit on
    monkeypatch.delenv("PENTHOUND_AUDIT_ENABLED", raising=False)
    for v in _OIDC_ENV:
        monkeypatch.delenv(v, raising=False)
    yield
    for v in _OIDC_ENV:
        os.environ.pop(v, None)


@pytest.fixture
def client():
    return TestClient(create_app())


@pytest.fixture
def viewer_key(_configured):
    _record, secret = api_key_store.create("viewer-key", "viewer", roles=role_store)
    return secret


def _events(caplog) -> list[dict]:
    return [json.loads(r.getMessage()) for r in caplog.records if r.name == "penthound.audit"]


# ── audit_enabled() gate ──


def test_audit_enabled_follows_auth_then_flag(monkeypatch):
    assert audit.audit_enabled() is True  # auth configured (fixture) → default on
    monkeypatch.setenv("PENTHOUND_AUDIT_ENABLED", "0")
    assert audit.audit_enabled() is False
    monkeypatch.setenv("PENTHOUND_AUDIT_ENABLED", "true")
    assert audit.audit_enabled() is True


# ── what gets logged ──


def test_denied_write_is_audited_with_actor(client, viewer_key, caplog):
    caplog.set_level(logging.INFO, logger="penthound.audit")
    r = client.post("/api/scans", headers={"X-API-Key": viewer_key}, json={})
    assert r.status_code == 403
    evts = [e for e in _events(caplog) if e["path"] == "/api/scans" and e["method"] == "POST"]
    assert len(evts) == 1
    e = evts[0]
    assert e["outcome"] == "denied"
    assert e["status"] == 403
    assert e["capability"] == "penthound:run"
    assert e["actor"]["subject"] == "apikey:viewer-key"
    assert e["actor"]["source"] == "api_key"


def test_allowed_write_is_audited(client, caplog):
    caplog.set_level(logging.INFO, logger="penthound.audit")
    r = client.put("/api/config", headers={"X-API-Key": ADMIN_KEY}, json={})
    assert r.status_code == 200
    evts = [e for e in _events(caplog) if e["path"] == "/api/config" and e["method"] == "PUT"]
    assert len(evts) == 1
    assert evts[0]["outcome"] == "allowed"
    assert evts[0]["capability"] == "platform:config_write"
    assert evts[0]["actor"]["source"] == "api_key"


def test_unauthenticated_write_is_audited_as_anonymous(client, caplog):
    caplog.set_level(logging.INFO, logger="penthound.audit")
    r = client.post("/api/scans", json={})  # no credential
    assert r.status_code == 401
    evts = [e for e in _events(caplog) if e["path"] == "/api/scans"]
    assert len(evts) == 1
    assert evts[0]["outcome"] == "denied"
    assert evts[0]["status"] == 401
    assert evts[0]["actor"]["source"] == "anonymous"
    assert evts[0]["actor"]["subject"] is None


def test_concrete_resource_id_is_recorded_not_the_template(client, caplog):
    # A parametrized route must log WHICH resource was hit (the scan id), while the
    # capability still resolves from the route template. 404 (unknown scan) is still
    # audited because DELETE is state-changing.
    caplog.set_level(logging.INFO, logger="penthound.audit")
    r = client.delete("/api/scans/scan-abc-123", headers={"X-API-Key": ADMIN_KEY})
    assert r.status_code == 404
    evts = [e for e in _events(caplog) if e["method"] == "DELETE"]
    assert len(evts) == 1
    e = evts[0]
    assert e["path"] == "/api/scans/scan-abc-123"  # concrete id, not {scan_id}
    assert e["route"] == "/api/scans/{scan_id}"  # template retained for grouping
    assert e["capability"] == "penthound:manage"  # resolved via the template


def test_query_string_is_not_recorded_in_path(client, caplog):
    caplog.set_level(logging.INFO, logger="penthound.audit")
    client.delete("/api/scans/s1?token=super-secret", headers={"X-API-Key": ADMIN_KEY})
    evts = [e for e in _events(caplog) if e["method"] == "DELETE"]
    assert evts[0]["path"] == "/api/scans/s1"
    for r in caplog.records:
        assert "super-secret" not in r.getMessage()


def test_successful_reads_are_not_audited(client, caplog):
    caplog.set_level(logging.INFO, logger="penthound.audit")
    # Use store-free reads so the test doesn't bind the shared SQLite singleton.
    assert client.get("/api/config", headers={"X-API-Key": ADMIN_KEY}).status_code == 200
    assert client.get("/api/health").status_code == 200
    # No audit line for a successful GET (keeps the trail signal-dense).
    assert not [e for e in _events(caplog) if e["method"] == "GET"]


def test_body_is_never_logged(client, caplog):
    caplog.set_level(logging.INFO, logger="penthound.audit")
    client.put(
        "/api/config",
        headers={"X-API-Key": ADMIN_KEY},
        json={"llm_api_key": "super-secret-value"},
    )
    for r in caplog.records:
        assert "super-secret-value" not in r.getMessage()


def test_disabled_flag_suppresses_audit(client, caplog, monkeypatch):
    caplog.set_level(logging.INFO, logger="penthound.audit")
    monkeypatch.setenv("PENTHOUND_AUDIT_ENABLED", "0")
    client.put("/api/config", headers={"X-API-Key": ADMIN_KEY}, json={})
    assert _events(caplog) == []


# ── Phase B: persistence + admin endpoint ──


def test_events_persist_and_audit_endpoint_returns_them(client):
    h = {"X-API-Key": ADMIN_KEY}
    assert client.put("/api/config", headers=h, json={}).status_code == 200
    r = client.get("/api/auth/audit", headers=h)
    assert r.status_code == 200
    events = r.json()["events"]
    assert any(
        e["method"] == "PUT" and e["path"] == "/api/config" and e["outcome"] == "allowed"
        for e in events
    )


def test_audit_endpoint_is_admin_only(client, viewer_key):
    assert client.get("/api/auth/audit", headers={"X-API-Key": viewer_key}).status_code == 403
