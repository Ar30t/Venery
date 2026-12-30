"""Tests for the control-plane RBAC engine (Phase 1: engine + API-key auth)."""

from __future__ import annotations

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from penthound.web.auth import permissions
from penthound.web.auth.api_keys import ApiKeyStore, api_key_store, principal_from_api_key
from penthound.web.auth.dependencies import auth_configured, require, require_admin
from penthound.web.auth.principal import LOCAL_ADMIN, build_principal
from penthound.web.auth.roles import RoleError, RoleStore, role_store
from penthound.web.auth.router import router as auth_router


# ── clean environment: isolate stores to tmp + unset auth env ──


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    # Point the process-wide singletons at tmp files (mutating the shared object,
    # so router/dependencies that hold the same reference see it too).
    monkeypatch.setattr(role_store, "_path", tmp_path / "roles.json")
    monkeypatch.setattr(api_key_store, "_path", tmp_path / "keys.json")
    for var in ("PENTHOUND_ADMIN_API_KEY", "PENTHOUND_OIDC_ISSUER", "PENTHOUND_OIDC_CLIENT_ID"):
        monkeypatch.delenv(var, raising=False)


# ── permissions ──


def test_expand_star_grants_everything():
    assert permissions.expand_capabilities({"*"}) == permissions.CAPABILITY_IDS


def test_expand_module_wildcard():
    got = permissions.expand_capabilities({"penthound:*"})
    assert "penthound:run" in got
    assert "penthound:read" in got
    assert not any(c.startswith("lymer") for c in got)


def test_expand_drops_unknown():
    assert permissions.expand_capabilities({"bogus:thing", "penthound:read"}) == {"penthound:read"}


def test_visible_modules_derived_from_caps():
    caps = permissions.expand_capabilities({"penthound:read", "reports:read"})
    assert permissions.visible_modules(caps) == ["penthound", "reports"]
    # platform caps never surface a nav module
    assert permissions.visible_modules({"platform:admin"}) == []


def test_is_valid_capability():
    assert permissions.is_valid_capability("penthound:run")
    assert permissions.is_valid_capability("reports:*")
    assert permissions.is_valid_capability("*")
    assert not permissions.is_valid_capability("penthound:teleport")
    assert not permissions.is_valid_capability("nope:*")


# ── role store ──


def test_builtin_roles_present(tmp_path):
    store = RoleStore(tmp_path / "r.json")
    names = {r.name for r in store.list_roles()}
    assert {"admin", "operator", "viewer"} <= names
    assert store.get("admin").capabilities == ["*"]


def test_create_and_persist_custom_role(tmp_path):
    store = RoleStore(tmp_path / "r.json")
    store.create("scanops", "Scan Ops", ["penthound:read", "penthound:run"], "runs pentests")
    # a fresh store instance re-reads from disk
    reloaded = RoleStore(tmp_path / "r.json").get("scanops")
    assert reloaded.capabilities == ["penthound:read", "penthound:run"]


def test_stored_role_with_removed_module_caps_stays_editable(tmp_path):
    path = tmp_path / "r.json"
    path.write_text(
        '{"version": 1, "roles": [{"name": "legacy", "label": "Legacy",'
        ' "capabilities": ["penthound:read", "hardlimits:read", "cloudgonewild:*"]}]}',
        encoding="utf-8",
    )
    store = RoleStore(path)
    assert store.get("legacy").capabilities == ["penthound:read"]
    assert store.update("legacy", label="Renamed").label == "Renamed"


def test_cannot_shadow_or_mutate_builtin(tmp_path):
    store = RoleStore(tmp_path / "r.json")
    with pytest.raises(RoleError):
        store.create("admin", "X", ["*"])
    with pytest.raises(RoleError, match="cannot be edited"):
        store.update("viewer", label="Nope")
    with pytest.raises(RoleError, match="cannot be deleted"):
        store.delete("operator")


def test_role_validation_rejects_bad_name_and_caps(tmp_path):
    store = RoleStore(tmp_path / "r.json")
    with pytest.raises(RoleError, match="Invalid role name"):
        store.create("Bad Name!", "x", ["penthound:read"])
    with pytest.raises(RoleError, match="Unknown capabilities"):
        store.create("ok", "ok", ["penthound:fly"])


# ── principal ──


def test_build_principal_unions_and_expands(tmp_path):
    store = RoleStore(tmp_path / "r.json")
    store.create("dual", "Dual", ["penthound:*", "reports:read"])
    p = build_principal(
        subject="u1",
        display_name="U1",
        email="u@x.io",
        role_names=["dual", "ghost"],
        source="oidc",
        store=store,
    )
    assert p.roles == ("dual",)  # unknown role dropped
    assert p.has("penthound:run")
    assert p.has("reports:read")
    assert not p.has("platform:admin")
    assert set(p.visible_modules) == {"penthound", "reports"}


def test_local_admin_has_everything():
    assert LOCAL_ADMIN.is_admin
    assert LOCAL_ADMIN.has("platform:config_write")
    assert LOCAL_ADMIN.capabilities == permissions.CAPABILITY_IDS


# ── api keys ──


def test_api_key_roundtrip(tmp_path):
    store = ApiKeyStore(tmp_path / "k.json")
    record, secret = store.create("ci", "viewer", roles=role_store)
    assert secret.startswith("pwn_")
    assert record.role == "viewer"
    p = store.resolve(secret, roles=role_store)
    assert p is not None
    assert p.roles == ("viewer",)
    assert p.has("penthound:read")
    assert store.resolve("pwn_wrong", roles=role_store) is None
    # metadata never leaks the secret/hash
    meta = store.list_metadata()[0]
    assert "secret" not in meta
    assert "hash" not in meta


def test_bootstrap_admin_key(monkeypatch):
    monkeypatch.setenv("PENTHOUND_ADMIN_API_KEY", "super-secret")
    p = principal_from_api_key("super-secret")
    assert p is not None
    assert p.is_admin
    assert principal_from_api_key("nope") is None


def test_create_key_rejects_unknown_role(tmp_path):
    store = ApiKeyStore(tmp_path / "k.json")
    with pytest.raises(Exception, match="Unknown role"):
        store.create("ci-key", "wizard", roles=role_store)


# ── require() enforcement primitive ──


def test_require_allows_and_denies():
    p = build_principal(
        subject="u",
        display_name="u",
        email=None,
        role_names=["viewer"],
        source="oidc",
        store=role_store,
    )
    assert require("penthound:read")(principal=p) is p
    with pytest.raises(HTTPException) as exc:
        require("penthound:run")(principal=p)
    assert exc.value.status_code == 403


def test_require_admin_denies_non_admin():
    p = build_principal(
        subject="u",
        display_name="u",
        email=None,
        role_names=["operator"],
        source="oidc",
        store=role_store,
    )
    with pytest.raises(HTTPException):
        require_admin(principal=p)


# ── router integration (optional-until-configured gate) ──


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(auth_router)
    return TestClient(app)


def test_me_open_when_unconfigured():
    assert not auth_configured()
    r = _client().get("/api/auth/me")
    assert r.status_code == 200
    body = r.json()
    assert body["source"] == "local"
    assert body["is_admin"] is True
    assert body["auth_configured"] is False


def test_requires_credential_once_configured(monkeypatch):
    monkeypatch.setenv("PENTHOUND_ADMIN_API_KEY", "boot-key")
    assert auth_configured()
    client = _client()
    # no credential → 401
    assert client.get("/api/auth/me").status_code == 401
    # bootstrap admin key → 200 admin
    r = client.get("/api/auth/me", headers={"X-API-Key": "boot-key"})
    assert r.status_code == 200
    assert r.json()["is_admin"] is True


def test_admin_can_create_role_and_key_via_api():
    client = _client()  # unconfigured → caller is local admin
    r = client.post(
        "/api/auth/roles",
        json={
            "name": "scanops",
            "label": "Scan Ops",
            "capabilities": ["penthound:read", "penthound:run"],
            "description": "",
        },
    )
    assert r.status_code == 200
    assert r.json()["name"] == "scanops"

    k = client.post("/api/auth/keys", json={"name": "ci-bot", "role": "scanops"})
    assert k.status_code == 200
    secret = k.json()["secret"]
    assert secret.startswith("pwn_")

    # the created key authenticates with exactly the role's capabilities
    p = principal_from_api_key(secret)
    assert p is not None
    assert p.has("penthound:run")
    assert not p.has("reports:read")


def test_forbidden_role_mutation_returns_400():
    client = _client()
    assert client.put("/api/auth/roles/admin", json={"label": "x"}).status_code == 400
    assert client.delete("/api/auth/roles/viewer").status_code == 400


def test_login_metadata_is_public():
    # The SPA fetches this BEFORE authenticating, so it must never require a credential.
    r = _client().get("/api/auth/login")
    assert r.status_code == 200
    body = r.json()
    assert body["auth_configured"] is False
    assert body["oidc"] == {"enabled": False}


def test_login_metadata_public_even_when_configured(monkeypatch):
    monkeypatch.setenv("PENTHOUND_ADMIN_API_KEY", "k")
    r = _client().get("/api/auth/login")  # no credential
    assert r.status_code == 200
    assert r.json()["auth_configured"] is True
