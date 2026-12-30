"""FastAPI enforcement primitives: resolve the caller, then require capabilities.

Enforcement is *optional until configured*: with neither OIDC nor any API key set,
every request resolves to a full-access local admin (the app behaves exactly as it
does today). The moment an operator adds an issuer or a key, unauthenticated /
under-privileged requests start getting 401/403.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi import Depends, HTTPException, Request, status

from .api_keys import KEY_PREFIX, api_keys_configured, principal_from_api_key
from .oidc import oidc_configured, principal_from_token
from .principal import LOCAL_ADMIN, Principal
from .stream_tickets import redeem


if TYPE_CHECKING:
    from collections.abc import Callable


def auth_configured() -> bool:
    """Whether any auth source is set. Drives the optional-until-configured gate."""
    return oidc_configured() or api_keys_configured()


def _extract_credential(request: Request) -> str | None:
    header = request.headers.get("authorization")
    if header and header.lower().startswith("bearer "):
        return header[7:].strip()
    return request.headers.get("x-api-key") or None


def get_current_principal(request: Request) -> Principal:
    """Resolve the caller to a Principal, or raise 401.

    Order: API key (fast, no network) → OIDC JWT. When auth is unconfigured, returns
    the local admin so nothing breaks.
    """
    if not auth_configured():
        request.state.principal = LOCAL_ADMIN  # for the audit middleware
        return LOCAL_ADMIN

    credential = _extract_credential(request)
    if not credential:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # API-key path (bootstrap env key or a stored key). Keys carry a recognizable
    # prefix; anything else is treated as an OIDC token.
    principal: Principal | None = None
    if credential.startswith(KEY_PREFIX) or not _looks_like_jwt(credential):
        principal = principal_from_api_key(credential)
    if principal is None and _looks_like_jwt(credential):
        principal = principal_from_token(credential)

    if principal is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    request.state.principal = principal  # for the audit middleware
    return principal


def _looks_like_jwt(value: str) -> bool:
    return value.count(".") == 2 and not value.startswith(KEY_PREFIX)


def require(*capabilities: str) -> Callable[..., Principal]:
    """Dependency factory: require ALL of ``capabilities``, else 403.

    Usage:  ``@router.post("/scans", dependencies=[Depends(require("penthound:run"))])``
    """

    def _guard(principal: Principal = Depends(get_current_principal)) -> Principal:  # noqa: B008
        missing = [c for c in capabilities if not principal.has(c)]
        if missing:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing capability: {', '.join(missing)}",
            )
        return principal

    return _guard


def require_any(*capabilities: str) -> Callable[..., Principal]:
    """Dependency factory: require AT LEAST ONE of ``capabilities``, else 403."""

    def _guard(principal: Principal = Depends(get_current_principal)) -> Principal:  # noqa: B008
        if not any(principal.has(c) for c in capabilities):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires one of: {', '.join(capabilities)}",
            )
        return principal

    return _guard


# Admin gate for role/key management.
require_admin = require("platform:admin")


def resolve_ws_principal(ticket: str | None) -> Principal | None:
    """Principal for a WebSocket connection (which can't carry an auth header).

    Returns the local admin when auth is off, else the single-use ticket's
    Principal, else ``None`` (the caller should close the socket). Phase 3 wires
    this into the scan-stream endpoint.
    """
    if not auth_configured():
        return LOCAL_ADMIN
    if not ticket:
        return None
    return redeem(ticket)
