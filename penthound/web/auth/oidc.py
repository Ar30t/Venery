"""App-native OIDC: verify a human's JWT and map its groups to roles.

Flow: the SPA logs the user in against the IdP (Phase 4) and sends the resulting
access token as ``Authorization: Bearer <jwt>``. Here we verify it against the
IdP's JWKS (discovered from the issuer), then turn its groups claim into role
names via the configurable group→role map, and build a Principal. A token that
fails any check yields ``None`` — the caller then returns 401 (fails closed).
"""

from __future__ import annotations

import json
import logging
import threading
from typing import TYPE_CHECKING, Any

import jwt
import requests
from jwt import PyJWKClient

from penthound.config import Config

from .principal import build_principal
from .roles import role_store


if TYPE_CHECKING:
    from .principal import Principal
    from .roles import RoleStore

logger = logging.getLogger(__name__)

_DISCOVERY_SUFFIX = "/.well-known/openid-configuration"
_lock = threading.Lock()
_discovery_cache: dict[str, dict[str, Any]] = {}
_jwks_clients: dict[str, PyJWKClient] = {}


class TokenError(Exception):
    """Raised when a bearer token is missing or fails verification."""


def oidc_configured() -> bool:
    """True once an issuer and client id are set (auth then enforces for humans)."""
    return bool(Config.get("penthound_oidc_issuer") and Config.get("penthound_oidc_client_id"))


# ── discovery + JWKS (cached) ──


def _discovery(issuer: str) -> dict[str, Any]:
    with _lock:
        cached = _discovery_cache.get(issuer)
    if cached is not None:
        return cached
    url = issuer.rstrip("/") + _DISCOVERY_SUFFIX
    resp = requests.get(url, timeout=10)
    resp.raise_for_status()
    doc: dict[str, Any] = resp.json()
    with _lock:
        _discovery_cache[issuer] = doc
    return doc


def _jwks_url() -> str | None:
    explicit = Config.get("penthound_oidc_jwks_url")
    if explicit:
        return str(explicit)
    issuer = Config.get("penthound_oidc_issuer")
    if not issuer:
        return None
    try:
        return _discovery(str(issuer)).get("jwks_uri")
    except Exception:  # noqa: BLE001 - discovery failures fall back to "unresolvable"
        logger.warning("OIDC discovery failed for issuer %s", issuer, exc_info=True)
        return None


def _jwks_client(url: str) -> PyJWKClient:
    with _lock:
        client = _jwks_clients.get(url)
        if client is None:
            client = PyJWKClient(url)  # PyJWKClient caches signing keys internally
            _jwks_clients[url] = client
        return client


# ── verification ──


def verify_token(token: str) -> dict[str, Any]:
    """Verify signature, issuer, audience and expiry; return the claims."""
    url = _jwks_url()
    if not url:
        raise TokenError("OIDC JWKS URL is not resolvable")
    issuer = Config.get("penthound_oidc_issuer")
    audience = Config.get("penthound_oidc_audience")
    algorithms = [
        a.strip()
        for a in str(Config.get("penthound_oidc_algorithms") or "RS256").split(",")
        if a.strip()
    ]
    try:
        signing_key = _jwks_client(url).get_signing_key_from_jwt(token)
        return jwt.decode(
            token,
            signing_key.key,
            algorithms=algorithms,
            audience=audience or None,
            issuer=str(issuer) if issuer else None,
            options={"verify_aud": bool(audience), "require": ["exp"]},
        )
    except jwt.PyJWTError as e:
        raise TokenError(f"Invalid token: {e}") from e
    except Exception as e:
        raise TokenError(f"Token verification failed: {e}") from e


# ── group → role mapping ──


def _extract_groups(claims: dict[str, Any]) -> list[str]:
    claim = str(Config.get("penthound_oidc_roles_claim") or "groups")
    value = claims.get(claim)
    if value is None:
        return []
    if isinstance(value, str):
        return [g.strip() for g in value.split(",") if g.strip()]
    if isinstance(value, (list, tuple)):
        return [str(x) for x in value]
    return [str(value)]


def _group_role_map() -> dict[str, list[str]]:
    """PENTHOUND_OIDC_GROUP_ROLES as JSON: {"<group>": "role" | ["role", ...]}."""
    raw = Config.get("penthound_oidc_group_roles")
    if not raw:
        return {}
    try:
        data = json.loads(str(raw))
    except json.JSONDecodeError:
        logger.warning("PENTHOUND_OIDC_GROUP_ROLES is not valid JSON; ignoring.")
        return {}
    if not isinstance(data, dict):
        return {}
    out: dict[str, list[str]] = {}
    for group, roles in data.items():
        out[str(group)] = [roles] if isinstance(roles, str) else [str(r) for r in roles]
    return out


def map_groups_to_roles(groups: list[str], *, roles: RoleStore) -> list[str]:
    """Resolve a user's groups to role names (mapping + direct name match + default)."""
    mapping = _group_role_map()
    result: list[str] = []
    for group in groups:
        result.extend(mapping.get(group, []))
        if roles.get(group) is not None:  # a group whose name IS a role
            result.append(group)
    default = Config.get("penthound_oidc_default_role")
    if default:
        result.append(str(default))
    # de-dup, preserve order
    seen: set[str] = set()
    unique: list[str] = []
    for role in result:
        if role not in seen:
            seen.add(role)
            unique.append(role)
    return unique


def principal_from_token(token: str, *, roles: RoleStore | None = None) -> Principal | None:
    """Verify a bearer JWT and build the caller's Principal, or None if invalid."""
    roles = roles or role_store
    try:
        claims = verify_token(token)
    except TokenError as e:
        logger.info("OIDC token rejected: %s", e)
        return None
    subject = str(claims.get("sub") or "")
    if not subject:
        return None
    email = claims.get("email")
    display = claims.get("name") or claims.get("preferred_username") or email or subject
    role_names = map_groups_to_roles(_extract_groups(claims), roles=roles)
    return build_principal(
        subject=subject,
        display_name=str(display),
        email=str(email) if email else None,
        role_names=role_names,
        source="oidc",
        store=roles,
    )


def spa_metadata() -> dict[str, object]:
    """Public values the SPA needs to start a login redirect (no secrets)."""
    if not oidc_configured():
        return {"enabled": False}
    issuer = str(Config.get("penthound_oidc_issuer"))
    meta: dict[str, object] = {
        "enabled": True,
        "issuer": issuer,
        "client_id": Config.get("penthound_oidc_client_id"),
        "audience": Config.get("penthound_oidc_audience"),
        "roles_claim": Config.get("penthound_oidc_roles_claim") or "groups",
        "verification_ready": True,
    }
    try:
        doc = _discovery(issuer)
        meta["authorization_endpoint"] = doc.get("authorization_endpoint")
        meta["token_endpoint"] = doc.get("token_endpoint")
        meta["end_session_endpoint"] = doc.get("end_session_endpoint")
    except Exception:  # noqa: BLE001 - metadata is best-effort; login can still proceed
        logger.debug("OIDC discovery unavailable for spa_metadata", exc_info=True)
    return meta


def reset_caches() -> None:
    """Drop cached discovery + JWKS clients (tests, or after a config change)."""
    with _lock:
        _discovery_cache.clear()
        _jwks_clients.clear()
