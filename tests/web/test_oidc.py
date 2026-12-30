"""Tests for Phase 2: OIDC verification, group→role mapping, WS stream tickets."""

from __future__ import annotations

import time
import types

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient

from penthound.web.auth import oidc, stream_tickets
from penthound.web.auth.api_keys import api_key_store
from penthound.web.auth.dependencies import resolve_ws_principal
from penthound.web.auth.principal import build_principal
from penthound.web.auth.roles import role_store
from penthound.web.auth.router import router as auth_router


ISSUER = "https://idp.example.com"


@pytest.fixture
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(autouse=True)
def _oidc_env(rsa_key, tmp_path, monkeypatch):
    # Isolate the role + api-key stores so auth_configured() is driven purely by env.
    monkeypatch.setattr(role_store, "_path", tmp_path / "roles.json")
    monkeypatch.setattr(api_key_store, "_path", tmp_path / "keys.json")
    monkeypatch.delenv("PENTHOUND_ADMIN_API_KEY", raising=False)
    # Configure OIDC.
    monkeypatch.setenv("PENTHOUND_OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("PENTHOUND_OIDC_CLIENT_ID", "web")
    monkeypatch.setenv("PENTHOUND_OIDC_AUDIENCE", "web")
    for v in (
        "PENTHOUND_OIDC_GROUP_ROLES",
        "PENTHOUND_OIDC_DEFAULT_ROLE",
        "PENTHOUND_OIDC_JWKS_URL",
        "PENTHOUND_OIDC_ALGORITHMS",
    ):
        monkeypatch.delenv(v, raising=False)
    # Short-circuit JWKS resolution to our fixture's public key (no network).
    pub = rsa_key.public_key()

    def _fake_jwks(_url):
        signing_key = types.SimpleNamespace(key=pub)
        return types.SimpleNamespace(get_signing_key_from_jwt=lambda _t: signing_key)

    monkeypatch.setattr(oidc, "_jwks_url", lambda: "https://idp/jwks")
    monkeypatch.setattr(oidc, "_jwks_client", _fake_jwks)
    oidc.reset_caches()
    stream_tickets.reset()


def _token(rsa_key, **claims) -> str:
    now = int(time.time())
    payload = {"iss": ISSUER, "aud": "web", "sub": "user-1", "iat": now, "exp": now + 300}
    payload.update(claims)
    return jwt.encode(payload, rsa_key, algorithm="RS256")


# ── verification + group mapping ──


def test_verifies_and_maps_group_to_role(rsa_key, monkeypatch):
    monkeypatch.setenv("PENTHOUND_OIDC_GROUP_ROLES", '{"secops": "admin"}')
    p = oidc.principal_from_token(_token(rsa_key, email="u@x.io", name="U", groups=["secops"]))
    assert p is not None
    assert p.subject == "user-1"
    assert p.email == "u@x.io"
    assert p.source == "oidc"
    assert p.is_admin  # secops → admin


def test_default_role_when_no_group_matches(rsa_key, monkeypatch):
    monkeypatch.setenv("PENTHOUND_OIDC_DEFAULT_ROLE", "viewer")
    p = oidc.principal_from_token(_token(rsa_key, groups=["random"]))
    assert p is not None
    assert p.roles == ("viewer",)
    assert p.has("penthound:read")
    assert not p.has("penthound:run")


def test_group_named_as_existing_role(rsa_key):
    # A group whose name IS a role ("operator") grants that role directly.
    p = oidc.principal_from_token(_token(rsa_key, groups=["operator"]))
    assert p is not None
    assert "operator" in p.roles


def test_no_roles_means_authenticated_but_powerless(rsa_key):
    p = oidc.principal_from_token(_token(rsa_key, groups=["unmapped"]))
    assert p is not None
    assert p.roles == ()
    assert p.capabilities == frozenset()


def test_expired_token_rejected(rsa_key):
    now = int(time.time())
    tok = jwt.encode(
        {"iss": ISSUER, "aud": "web", "sub": "u", "iat": now - 600, "exp": now - 300},
        rsa_key,
        algorithm="RS256",
    )
    assert oidc.principal_from_token(tok) is None


def test_wrong_issuer_rejected(rsa_key):
    assert oidc.principal_from_token(_token(rsa_key, iss="https://evil.example.com")) is None


def test_wrong_audience_rejected(rsa_key):
    assert oidc.principal_from_token(_token(rsa_key, aud="some-other-app")) is None


def test_bad_signature_rejected():
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    tok = jwt.encode(
        {"iss": ISSUER, "aud": "web", "sub": "u", "iat": now, "exp": now + 300},
        other,
        algorithm="RS256",  # signed by a key the JWKS doesn't know
    )
    assert oidc.principal_from_token(tok) is None


# ── spa metadata ──


def test_spa_metadata_enabled_with_discovery(monkeypatch):
    monkeypatch.setattr(
        oidc,
        "_discovery",
        lambda _issuer: {
            "authorization_endpoint": ISSUER + "/auth",
            "token_endpoint": ISSUER + "/token",
        },
    )
    meta = oidc.spa_metadata()
    assert meta["enabled"] is True
    assert meta["verification_ready"] is True
    assert meta["authorization_endpoint"] == ISSUER + "/auth"


def test_spa_metadata_disabled_when_no_issuer(monkeypatch):
    monkeypatch.delenv("PENTHOUND_OIDC_ISSUER")
    assert oidc.spa_metadata() == {"enabled": False}


# ── stream tickets ──


def _viewer():
    return build_principal(
        subject="u",
        display_name="u",
        email=None,
        role_names=["viewer"],
        source="oidc",
        store=role_store,
    )


def test_ticket_is_single_use():
    p = _viewer()
    token = stream_tickets.issue(p)
    assert stream_tickets.redeem(token) is p
    assert stream_tickets.redeem(token) is None  # consumed on first redeem


def test_ticket_expires(monkeypatch):
    clock = {"t": 1000.0}
    monkeypatch.setattr(stream_tickets.time, "monotonic", lambda: clock["t"])
    token = stream_tickets.issue(_viewer())
    clock["t"] += stream_tickets.TICKET_TTL_SECONDS + 1
    assert stream_tickets.redeem(token) is None


def test_redeem_unknown_ticket():
    assert stream_tickets.redeem("nope") is None


# ── ws principal resolution ──


def test_resolve_ws_principal_requires_ticket_when_configured():
    # OIDC configured by the fixture → a WS needs a valid ticket.
    assert resolve_ws_principal(None) is None
    assert resolve_ws_principal("bogus") is None
    p = _viewer()
    token = stream_tickets.issue(p)
    assert resolve_ws_principal(token) is p


def test_resolve_ws_principal_open_when_unconfigured(monkeypatch):
    monkeypatch.delenv("PENTHOUND_OIDC_ISSUER")
    monkeypatch.delenv("PENTHOUND_OIDC_CLIENT_ID")
    principal = resolve_ws_principal(None)
    assert principal is not None
    assert principal.source == "local"


# ── end-to-end through the router ──


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(auth_router)
    return TestClient(app)


def test_me_accepts_oidc_bearer(rsa_key, monkeypatch):
    monkeypatch.setenv("PENTHOUND_OIDC_DEFAULT_ROLE", "viewer")
    token = _token(rsa_key, email="u@x.io", groups=[])
    r = _client().get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    body = r.json()
    assert body["source"] == "oidc"
    assert body["email"] == "u@x.io"
    assert "viewer" in body["roles"]


def test_ws_ticket_endpoint_issues_redeemable_ticket(monkeypatch):
    monkeypatch.delenv("PENTHOUND_OIDC_ISSUER")
    monkeypatch.delenv("PENTHOUND_OIDC_CLIENT_ID")  # unconfigured → local admin can mint
    r = _client().post("/api/auth/ws-ticket")
    assert r.status_code == 200
    ticket = r.json()["ticket"]
    assert stream_tickets.redeem(ticket) is not None
