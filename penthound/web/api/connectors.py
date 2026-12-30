"""/api/connectors — cross-account egress relays.

Two-step, capability-gated (see enforcement.ROUTE_CAPS):
- Admins (``connector:manage``) create/scope/delete connector records.
- The connector agent (``connector:register`` / ``connector:heartbeat``) reports its
  WireGuard pubkey + liveness against a pre-provisioned record — it can't set scope.

Guarded wholesale by ``enforce`` when included in app.py; no per-route deps needed.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from penthound.web.auth.connectors import ConnectorError, connector_registry
from penthound.web.auth.dependencies import get_current_principal


if TYPE_CHECKING:
    from penthound.web.auth.principal import Principal


router = APIRouter(prefix="/api/connectors", tags=["connectors"])


class ConnectorCreateBody(BaseModel):
    name: str = Field(min_length=2, max_length=39)
    label: str = Field(min_length=1, max_length=60)
    scope_cidrs: list[str] = Field(default_factory=list)
    scope_hosts: list[str] = Field(default_factory=list)


class ConnectorUpdateBody(BaseModel):
    label: str | None = Field(default=None, max_length=60)
    scope_cidrs: list[str] | None = None
    scope_hosts: list[str] | None = None


class RegisterBody(BaseModel):
    wg_pubkey: str = Field(min_length=1, max_length=64)
    endpoint: str = Field(default="", max_length=255)


def _http_error(e: ConnectorError) -> HTTPException:
    msg = str(e)
    not_found = "not found" in msg or "not provisioned" in msg
    code = status.HTTP_404_NOT_FOUND if not_found else status.HTTP_400_BAD_REQUEST
    return HTTPException(code, msg)


@router.get("")
def list_connectors() -> dict[str, object]:
    return {"connectors": [c.to_dict() for c in connector_registry.list_connectors()]}


@router.post("")
def create_connector(
    body: ConnectorCreateBody,
    principal: Principal = Depends(get_current_principal),  # noqa: B008
) -> dict[str, object]:
    try:
        rec = connector_registry.create(
            body.name,
            body.label,
            scope_cidrs=body.scope_cidrs,
            scope_hosts=body.scope_hosts,
            created_by=principal.subject,
        )
    except ConnectorError as e:
        raise _http_error(e) from e
    return rec.to_dict()


@router.put("/{name}")
def update_connector(name: str, body: ConnectorUpdateBody) -> dict[str, object]:
    try:
        rec = connector_registry.update_scope(
            name, scope_cidrs=body.scope_cidrs, scope_hosts=body.scope_hosts, label=body.label
        )
    except ConnectorError as e:
        raise _http_error(e) from e
    return rec.to_dict()


@router.delete("/{name}")
def delete_connector(name: str) -> dict[str, str]:
    try:
        connector_registry.delete(name)
    except ConnectorError as e:
        raise _http_error(e) from e
    return {"status": "deleted", "name": name}


@router.post("/{name}/register")
def register_connector(name: str, body: RegisterBody) -> dict[str, object]:
    try:
        rec = connector_registry.register(name, wg_pubkey=body.wg_pubkey, endpoint=body.endpoint)
    except ConnectorError as e:
        raise _http_error(e) from e
    return rec.to_dict()


@router.post("/{name}/heartbeat")
def heartbeat_connector(name: str) -> dict[str, str]:
    try:
        rec = connector_registry.heartbeat(name)
    except ConnectorError as e:
        raise _http_error(e) from e
    return {"status": "ok", "name": name, "last_seen": rec.last_seen}
