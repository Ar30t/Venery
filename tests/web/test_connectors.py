"""Connector registry + /api/connectors RBAC (Phase 1).

Covers the store (scope validation, admin-owned scope, agent register/heartbeat) and
the two-step capability model: admins manage; a `connector`-role key can only
register/heartbeat, never create or widen scope.
"""

from __future__ import annotations

import base64
import os

import pytest
from fastapi.testclient import TestClient

from penthound.runtime.connector_wg import build_connector_wg, generate_wg_keypair
from penthound.web.app import create_app
from penthound.web.auth.api_keys import api_key_store
from penthound.web.auth.connectors import ConnectorError, ConnectorRegistry, connector_registry
from penthound.web.auth.roles import role_store
from penthound.web.schemas import ScanCreateRequest
from penthound.web.services.scan_manager import scan_manager


ADMIN_KEY = "connector-admin-key"
PUBKEY = "A" * 43 + "="  # shape of a WireGuard base64 pubkey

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
    monkeypatch.setattr(connector_registry, "_path", tmp_path / "connectors.json")
    monkeypatch.setenv("PENTHOUND_ADMIN_API_KEY", ADMIN_KEY)  # auth configured
    monkeypatch.setenv("PENTHOUND_AUDIT_ENABLED", "0")  # don't write audit.jsonl in tests
    for v in _OIDC_ENV:
        monkeypatch.delenv(v, raising=False)
    yield
    for v in _OIDC_ENV:
        os.environ.pop(v, None)


@pytest.fixture
def client():
    return TestClient(create_app())


# ── registry unit tests ───────────────────────────────────────────────────


def test_create_requires_scope(tmp_path):
    reg = ConnectorRegistry(path=tmp_path / "c.json")
    with pytest.raises(ConnectorError):
        reg.create("edge", "Edge", scope_cidrs=[], scope_hosts=[])


def test_create_rejects_bad_cidr(tmp_path):
    reg = ConnectorRegistry(path=tmp_path / "c.json")
    with pytest.raises(ConnectorError):
        reg.create("edge", "Edge", scope_cidrs=["not-a-cidr"])


def test_scope_allows_cidr_and_hosts(tmp_path):
    reg = ConnectorRegistry(path=tmp_path / "c.json")
    rec = reg.create(
        "edge",
        "Edge",
        scope_cidrs=["10.20.0.0/16"],
        scope_hosts=["api.example.com", ".internal"],
    )
    assert rec.scope_allows("10.20.5.6")
    assert rec.scope_allows("http://10.20.5.6:8080/x")
    assert not rec.scope_allows("10.99.0.1")
    assert rec.scope_allows("api.example.com")
    assert rec.scope_allows("https://app.internal/login")  # .suffix match
    assert not rec.scope_allows("evil.com")


def test_agent_register_requires_provisioned_record(tmp_path):
    reg = ConnectorRegistry(path=tmp_path / "c.json")
    with pytest.raises(ConnectorError):
        reg.register("ghost", wg_pubkey=PUBKEY)  # not created by an admin


def test_register_rejects_bad_pubkey(tmp_path):
    reg = ConnectorRegistry(path=tmp_path / "c.json")
    reg.create("edge", "Edge", scope_cidrs=["10.0.0.0/8"])
    with pytest.raises(ConnectorError):
        reg.register("edge", wg_pubkey="too-short")


def test_register_then_heartbeat(tmp_path):
    reg = ConnectorRegistry(path=tmp_path / "c.json")
    reg.create("edge", "Edge", scope_cidrs=["10.0.0.0/8"])
    rec = reg.register("edge", wg_pubkey=PUBKEY, endpoint="1.2.3.4:51820")
    assert rec.wg_pubkey == PUBKEY
    assert rec.last_seen
    first_seen = rec.last_seen
    beat = reg.heartbeat("edge")
    assert beat.last_seen >= first_seen


# ── HTTP + RBAC (two-step model) ──────────────────────────────────────────


def _admin(client):
    return {"X-API-Key": ADMIN_KEY}


def _key(role: str, name: str) -> str:
    _rec, secret = api_key_store.create(name, role, roles=role_store)
    return secret


def test_admin_creates_connector_then_lists_it(client):
    r = client.post(
        "/api/connectors",
        headers=_admin(client),
        json={"name": "acct-b", "label": "Account B", "scope_cidrs": ["10.20.0.0/16"]},
    )
    assert r.status_code == 200, r.text
    assert r.json()["name"] == "acct-b"
    listed = client.get("/api/connectors", headers=_admin(client))
    assert listed.status_code == 200
    assert any(c["name"] == "acct-b" for c in listed.json()["connectors"])


def test_connector_agent_can_register_and_heartbeat_but_not_manage(client):
    # admin provisions the record + scope
    assert (
        client.post(
            "/api/connectors",
            headers=_admin(client),
            json={"name": "acct-b", "label": "B", "scope_cidrs": ["10.20.0.0/16"]},
        ).status_code
        == 200
    )

    ck = {"X-API-Key": _key("connector", "acct-b-agent")}
    # agent registers its pubkey + heartbeats
    reg = client.post(
        "/api/connectors/acct-b/register",
        headers=ck,
        json={"wg_pubkey": PUBKEY, "endpoint": "1.2.3.4:51820"},
    )
    assert reg.status_code == 200, reg.text
    assert reg.json()["wg_pubkey"] == PUBKEY
    assert client.post("/api/connectors/acct-b/heartbeat", headers=ck).status_code == 200

    # but the agent CANNOT create/scope/delete (no connector:manage)
    assert (
        client.post(
            "/api/connectors",
            headers=ck,
            json={"name": "sneaky", "label": "x", "scope_cidrs": ["0.0.0.0/0"]},
        ).status_code
        == 403
    )
    assert client.delete("/api/connectors/acct-b", headers=ck).status_code == 403


def test_register_unknown_connector_is_404(client):
    ck = {"X-API-Key": _key("connector", "lonely-agent")}
    r = client.post(
        "/api/connectors/does-not-exist/register", headers=ck, json={"wg_pubkey": PUBKEY}
    )
    assert r.status_code == 404


def test_viewer_cannot_read_connectors(client):
    vk = {"X-API-Key": _key("viewer", "some-viewer")}
    assert client.get("/api/connectors", headers=vk).status_code == 403


# ── Phase 2: scan-create scope enforcement ────────────────────────────────


def _stub_scan_prereqs(monkeypatch):
    # Patch the class, not the shared instance: undoing an instance patch leaves the real
    # method set on the instance, where it hides class-level stubs in later tests.
    monkeypatch.setattr(type(scan_manager), "_validate_prerequisites", lambda _self: None)
    monkeypatch.setattr(type(scan_manager), "_ensure_runtime_ready", lambda _self: None)
    return scan_manager


def test_scan_rejects_target_outside_connector_scope(monkeypatch):
    connector_registry.create("acct-b", "B", scope_cidrs=["10.20.0.0/16"])
    sm = _stub_scan_prereqs(monkeypatch)
    req = ScanCreateRequest(targets=["http://evil.example.com"], connector_id="acct-b")
    with pytest.raises(ValueError, match="outside connector"):
        sm.start_scan(req)


def test_scan_rejects_unknown_connector(monkeypatch):
    sm = _stub_scan_prereqs(monkeypatch)
    req = ScanCreateRequest(targets=["10.20.5.5"], connector_id="ghost")
    with pytest.raises(ValueError, match="Unknown connector"):
        sm.start_scan(req)


# ── Phase 3b: sandbox WireGuard env builder ───────────────────────────────


def test_generate_wg_keypair_is_valid():
    priv, pub = generate_wg_keypair()
    assert priv != pub
    assert len(base64.b64decode(priv)) == 32  # Curve25519 raw key
    assert len(base64.b64decode(pub)) == 32


def test_build_connector_wg_env(monkeypatch):
    connector_registry.create("acct-b", "B", scope_cidrs=["10.20.0.0/16", "10.30.0.0/16"])
    monkeypatch.setenv("PENTHOUND_CONNECTOR_HUB_ENDPOINT", "nlb.example:51820")
    monkeypatch.setenv("PENTHOUND_CONNECTOR_HUB_PUBKEY", "HUBPUBKEY=")
    wg = build_connector_wg("acct-b", seed="scan-123")
    assert wg is not None
    assert wg.env["PENTHOUND_WG_HUB_ENDPOINT"] == "nlb.example:51820"
    assert wg.env["PENTHOUND_WG_TARGET_CIDRS"] == "10.20.0.0/16,10.30.0.0/16"
    assert wg.env["PENTHOUND_WG_ADDRESS"].startswith("10.99.")
    assert wg.overlay_ip.startswith("10.99.")


def test_build_connector_wg_none_when_hub_unset(monkeypatch):
    connector_registry.create("acct-b", "B", scope_cidrs=["10.20.0.0/16"])
    monkeypatch.delenv("PENTHOUND_CONNECTOR_HUB_ENDPOINT", raising=False)
    monkeypatch.delenv("PENTHOUND_CONNECTOR_HUB_PUBKEY", raising=False)
    assert build_connector_wg("acct-b", seed="s") is None  # hub not configured
    assert build_connector_wg("ghost", seed="s") is None  # unknown connector
