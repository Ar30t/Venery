"""Phase 3: route-level RBAC enforcement wired onto the real app.

Runs against the full ``create_app()`` with auth CONFIGURED (a bootstrap admin key),
so the optional gate is active and the capability table is exercised end to end.
"""

from __future__ import annotations

import json
import os

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from penthound.web.app import create_app
from penthound.web.auth import stream_tickets
from penthound.web.auth.api_keys import api_key_store
from penthound.web.auth.principal import build_principal
from penthound.web.auth.roles import role_store


ADMIN_KEY = "boot-admin-key"

# OIDC env vars the PUT /api/config handler may set directly on os.environ (not via
# monkeypatch), so they must be cleaned up after each test to avoid leaking.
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
def _configured_auth(tmp_path, monkeypatch):
    # Isolate ~/.penthound entirely: PUT /api/config calls save_current_config(), which
    # would otherwise persist this test's admin key into the real cli-config.json and
    # break every other test. HOME redirects config_dir(); the store singletons are
    # import-bound so also point them at tmp.
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(role_store, "_path", tmp_path / "roles.json")
    monkeypatch.setattr(api_key_store, "_path", tmp_path / "keys.json")
    monkeypatch.setenv("PENTHOUND_ADMIN_API_KEY", ADMIN_KEY)  # auth is now configured
    for v in _OIDC_ENV:
        monkeypatch.delenv(v, raising=False)
    stream_tickets.reset()
    yield
    # The config PUT handler mutates os.environ directly — undo any OIDC writes so
    # they don't leak into other tests (monkeypatch only reverts what it set).
    for v in _OIDC_ENV:
        os.environ.pop(v, None)


@pytest.fixture
def client():
    return TestClient(create_app())


@pytest.fixture
def viewer_key(_configured_auth):  # depend on isolation so the key lands in tmp
    _record, secret = api_key_store.create("viewer-key", "viewer", roles=role_store)
    return secret


def _admin(k=ADMIN_KEY):
    return {"X-API-Key": k}


# ── open surfaces stay open even when auth is configured ──


def test_health_probes_stay_open(client):
    # k8s liveness/readiness must never require auth.
    assert client.get("/api/health").status_code == 200
    # readiness may 503 on config, but must not be 401/403
    assert client.get("/api/health/ready").status_code in (200, 503)


def test_spa_fallback_stays_open(client):
    # The browser loads the SPA before it can log in.
    r = client.get("/login")
    assert r.status_code == 200
    assert "text/html" in r.headers.get("content-type", "")


@pytest.fixture
def static_client(tmp_path, monkeypatch):
    static = tmp_path / "static"
    (static / "assets").mkdir(parents=True)
    (static / "index.html").write_text("<html>app</html>")
    (static / "favicon.svg").write_text("<svg/>")
    (tmp_path / "secret.txt").write_text("TOP-SECRET")
    # Shares the root's name as a prefix, so a plain string check would let it through.
    (tmp_path / "static-old").mkdir()
    (tmp_path / "static-old" / "secret.txt").write_text("TOP-SECRET")
    monkeypatch.setattr("penthound.web.app.STATIC_DIR", static)
    return TestClient(create_app())


@pytest.mark.parametrize(
    "path",
    [
        "/..%2fsecret.txt",
        "/%2e%2e%2fsecret.txt",
        "/assets%2f..%2f..%2fsecret.txt",
        "/..%2fstatic-old%2fsecret.txt",
        "//etc/passwd",
        "/%2fetc%2fpasswd",
        "/%00",
        "/api/nope",
    ],
)
def test_spa_fallback_serves_nothing_outside_static(static_client, path):
    r = static_client.get(f"http://testserver{path}")
    assert r.status_code == 404
    assert "TOP-SECRET" not in r.text


def test_spa_fallback_serves_static_files_and_client_routes(static_client):
    assert static_client.get("/favicon.svg").text == "<svg/>"
    for path in ("/", "/scan/some-run", "/apidocs"):
        assert static_client.get(path).text == "<html>app</html>"


def test_viewer_cannot_preview_diff(client):
    _, viewer = api_key_store.create("viewer-key", "viewer", roles=role_store)
    r = client.post(
        "/api/scans/preview-diff",
        json={"repo_url": "https://github.com/org/repo"},
        headers={"x-api-key": viewer},
    )
    assert r.status_code == 403


def test_auth_me_reachable_without_login(client):
    # /api/auth/me self-resolves (401 body, but the route itself isn't capability-gated).
    assert client.get("/api/auth/me").status_code == 401  # configured → needs a credential


# ── unauthenticated is rejected ──


def test_unauthenticated_gets_401(client):
    assert client.get("/api/scans").status_code == 401
    assert client.get("/api/posture").status_code == 401
    assert client.get("/api/config").status_code == 401


# ── capability tiers ──


def test_viewer_can_read_but_not_write(client, viewer_key):
    h = {"X-API-Key": viewer_key}
    # viewer holds every *:read + platform:config_read
    assert client.get("/api/posture", headers=h).status_code == 200
    assert client.get("/api/config", headers=h).status_code == 200
    assert client.get("/api/scans", headers=h).status_code == 200
    # ...but not run/manage/config_write capabilities
    assert client.post("/api/scans", headers=h, json={}).status_code == 403
    assert client.put("/api/config", headers=h, json={}).status_code == 403
    assert client.delete("/api/store", headers=h).status_code == 403


def test_admin_passes_rbac_on_writes(client):
    # admin holds "*", so a capability-gated write passes RBAC (200) — unlike viewer's
    # 403. HOME is isolated to tmp, so the config save doesn't touch real state.
    assert client.put("/api/config", headers=_admin(), json={}).status_code == 200


def test_bad_key_rejected(client):
    assert client.get("/api/scans", headers={"X-API-Key": "pwn_not_a_real_key"}).status_code == 401


def test_oidc_config_round_trip(client):
    # SSO settings are configurable from the admin API (Settings → Access UI).
    h = _admin()
    before = client.get("/api/config", headers=h).json()
    assert "penthound_oidc_issuer" in before
    assert before["oidc_configured"] is False

    r = client.put(
        "/api/config",
        headers=h,
        json={
            "penthound_oidc_issuer": "https://idp.example.com",
            "penthound_oidc_client_id": "zf-web",
            "penthound_oidc_group_roles": '{"admins":"admin"}',
        },
    )
    assert r.status_code == 200

    after = client.get("/api/config", headers=h).json()
    assert after["penthound_oidc_issuer"] == "https://idp.example.com"
    assert after["penthound_oidc_client_id"] == "zf-web"
    assert after["oidc_configured"] is True


def test_clearing_a_config_field_persists(client, tmp_path):
    # Regression: clearing a field must drop it from the persisted cli-config.json so a
    # redeploy/restart can't resurrect it (the "cleared audience came back" bug).
    h = _admin()
    client.put("/api/config", headers=h, json={"penthound_oidc_audience": "aud-x"})
    assert client.get("/api/config", headers=h).json()["penthound_oidc_audience"] == "aud-x"

    client.put("/api/config", headers=h, json={"penthound_oidc_audience": ""})  # clear it
    assert not client.get("/api/config", headers=h).json()["penthound_oidc_audience"]

    saved = json.loads((tmp_path / ".penthound" / "cli-config.json").read_text())["env"]
    assert "PENTHOUND_OIDC_AUDIENCE" not in saved  # gone from disk → won't come back on restart


# ── WebSocket stream ticket gate ──


def _drain(ws) -> None:
    while True:
        ws.receive_json()


def test_ws_without_ticket_rejected(client):
    with pytest.raises(WebSocketDisconnect), client.websocket_connect("/api/scans/x/stream"):
        pass


def test_ws_with_valid_ticket_accepted(client):
    # A viewer (has penthound:read) mints a ticket, then the socket connects and, since
    # the scan doesn't exist, the server replays empty history and closes cleanly.
    viewer = build_principal(
        subject="u",
        display_name="u",
        email=None,
        role_names=["viewer"],
        source="api_key",
        store=role_store,
    )
    ticket = stream_tickets.issue(viewer)
    # Entering the context proves the handshake was ACCEPTED (a bad/absent ticket
    # closes with 1008 and raises on connect instead); draining then ends in a
    # disconnect once the empty-history replay closes the socket.
    with (
        client.websocket_connect(f"/api/scans/nope/stream?ticket={ticket}") as ws,
        pytest.raises(WebSocketDisconnect),
    ):
        _drain(ws)
