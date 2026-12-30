"""/api/auth — session introspection and admin management of roles + API keys.

All management endpoints require the ``platform:admin`` capability. In
optional-until-configured mode (no auth set), the caller is the local admin, so
these work openly until an operator turns auth on.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from . import api_keys as api_keys_mod
from . import audit, permissions, stream_tickets
from .dependencies import auth_configured, get_current_principal, require_admin
from .oidc import spa_metadata
from .roles import RoleError, role_store


if TYPE_CHECKING:
    from .principal import Principal


router = APIRouter(prefix="/api/auth", tags=["auth"])


class RoleBody(BaseModel):
    name: str = Field(min_length=2, max_length=39)
    label: str = Field(min_length=1, max_length=60)
    capabilities: list[str] = Field(default_factory=list)
    description: str = ""


class RoleUpdateBody(BaseModel):
    label: str | None = Field(default=None, max_length=60)
    capabilities: list[str] | None = None
    description: str | None = None


class KeyBody(BaseModel):
    name: str = Field(min_length=2, max_length=49)
    role: str


@router.get("/me")
def me(principal: Principal = Depends(get_current_principal)) -> dict[str, object]:  # noqa: B008
    """Who am I, what can I do, and which modules should the UI show."""
    return {
        **principal.to_public(),
        "auth_configured": auth_configured(),
        "oidc": spa_metadata(),
    }


@router.get("/login")
def login_metadata() -> dict[str, object]:
    """Public (no auth): what the SPA needs to render the sign-in screen — whether
    auth is on and the OIDC redirect details. Safe to expose; contains no secrets."""
    return {"auth_configured": auth_configured(), "oidc": spa_metadata()}


@router.post("/ws-ticket")
def ws_ticket(
    principal: Principal = Depends(get_current_principal),  # noqa: B008
) -> dict[str, object]:
    """Mint a short-lived, single-use ticket for authenticating a WebSocket stream.

    Browsers can't set an Authorization header on a WS handshake, so the SPA calls
    this over authenticated HTTP, then connects with ``?ticket=<t>``.
    """
    return {
        "ticket": stream_tickets.issue(principal),
        "expires_in": int(stream_tickets.TICKET_TTL_SECONDS),
    }


@router.get("/capabilities", dependencies=[Depends(require_admin)])
def capabilities() -> dict[str, object]:
    """The capability catalog, for the role-editor UI."""
    return permissions.catalog()


@router.get("/audit", dependencies=[Depends(require_admin)])
def audit_log(limit: int = 100) -> dict[str, object]:
    """Recent security audit events (newest first) for the admin Audit view."""
    return {"events": audit.read_recent(max(1, min(limit, 1000)))}


@router.get("/roles", dependencies=[Depends(require_admin)])
def list_roles() -> dict[str, object]:
    return {"roles": [r.to_dict() for r in role_store.list_roles()]}


@router.post("/roles", dependencies=[Depends(require_admin)])
def create_role(body: RoleBody) -> dict[str, object]:
    try:
        role = role_store.create(body.name, body.label, body.capabilities, body.description)
    except RoleError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e)) from e
    return role.to_dict()


@router.put("/roles/{name}", dependencies=[Depends(require_admin)])
def update_role(name: str, body: RoleUpdateBody) -> dict[str, object]:
    try:
        role = role_store.update(
            name,
            label=body.label,
            capabilities=body.capabilities,
            description=body.description,
        )
    except RoleError as e:
        code = status.HTTP_404_NOT_FOUND if "not found" in str(e) else status.HTTP_400_BAD_REQUEST
        raise HTTPException(code, str(e)) from e
    return role.to_dict()


@router.delete("/roles/{name}", dependencies=[Depends(require_admin)])
def delete_role(name: str) -> dict[str, str]:
    try:
        role_store.delete(name)
    except RoleError as e:
        code = status.HTTP_404_NOT_FOUND if "not found" in str(e) else status.HTTP_400_BAD_REQUEST
        raise HTTPException(code, str(e)) from e
    return {"status": "deleted", "name": name}


@router.get("/keys", dependencies=[Depends(require_admin)])
def list_keys() -> dict[str, object]:
    return {"keys": api_keys_mod.api_key_store.list_metadata()}


@router.post("/keys", dependencies=[Depends(require_admin)])
def create_key(body: KeyBody) -> dict[str, object]:
    try:
        record, secret = api_keys_mod.api_key_store.create(body.name, body.role, roles=role_store)
    except api_keys_mod.ApiKeyError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e)) from e
    # Secret returned exactly once — it is not stored in plaintext and cannot be re-shown.
    return {**record.to_metadata(), "secret": secret}


@router.delete("/keys/{name}", dependencies=[Depends(require_admin)])
def delete_key(name: str) -> dict[str, str]:
    try:
        api_keys_mod.api_key_store.delete(name)
    except api_keys_mod.ApiKeyError as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(e)) from e
    return {"status": "deleted", "name": name}
