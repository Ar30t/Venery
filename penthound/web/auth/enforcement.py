"""Route → capability enforcement.

A single auditable table maps every protected (method, path) to the capability it
requires. ``enforce`` is a FastAPI dependency that looks the current route up in
that table and checks the caller's Principal. It's applied to the HTTP-only module
routers via ``include_router(..., dependencies=[Depends(enforce)])`` and per-route
on the scans router (whose WebSocket authenticates separately via a stream ticket).

Anything not wrapped by ``enforce`` (health probes, the SPA/static fallback, and
the ``/api/auth`` login surface) stays open by construction.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from fastapi import Depends, HTTPException, Request, status

from .dependencies import get_current_principal


if TYPE_CHECKING:
    from .principal import Principal


logger = logging.getLogger(__name__)

# (METHOD, full route-path template) → required capability. Paths include the
# router prefix, exactly as FastAPI stores ``route.path``.
ROUTE_CAPS: dict[tuple[str, str], str] = {
    # ── Penthound (/api/scans) — the WebSocket /stream is auth'd via ticket, not here.
    ("GET", "/api/scans"): "penthound:read",
    # Clones a caller-supplied repo on the control plane, so it is not a read.
    ("POST", "/api/scans/preview-diff"): "penthound:run",
    ("POST", "/api/scans"): "penthound:run",
    ("GET", "/api/scans/{scan_id}"): "penthound:read",
    ("GET", "/api/scans/{scan_id}/findings"): "penthound:read",
    ("GET", "/api/scans/{scan_id}/attack-graph"): "penthound:read",
    ("GET", "/api/scans/{scan_id}/proofs/{report_id}"): "penthound:read",
    ("POST", "/api/scans/{scan_id}/sync-findings"): "penthound:sync",
    ("GET", "/api/scans/{scan_id}/events"): "penthound:read",
    ("GET", "/api/scans/{scan_id}/prior-validations"): "penthound:read",
    ("POST", "/api/scans/{scan_id}/rerun"): "penthound:run",
    ("GET", "/api/scans/{scan_id}/agents"): "penthound:read",
    ("POST", "/api/scans/{scan_id}/agents/{agent_id}/messages"): "penthound:manage",
    ("POST", "/api/scans/{scan_id}/agents/{agent_id}/stop"): "penthound:manage",
    ("POST", "/api/scans/{scan_id}/stop"): "penthound:manage",
    ("DELETE", "/api/scans/{scan_id}"): "penthound:manage",
    # ── Lymer (/api/threatmodel)
    ("POST", "/api/threatmodel"): "lymer:run",
    ("POST", "/api/threatmodel/upload"): "lymer:run",
    ("POST", "/api/threatmodel/jobs"): "lymer:run",
    ("POST", "/api/threatmodel/jobs/upload"): "lymer:run",
    ("GET", "/api/threatmodel/jobs"): "lymer:read",
    ("GET", "/api/threatmodel/jobs/{job_id}"): "lymer:read",
    ("GET", "/api/threatmodel/models"): "lymer:read",
    ("GET", "/api/threatmodel/asset/{asset_id}"): "lymer:read",
    ("GET", "/api/threatmodel/asset/{asset_id}/versions"): "lymer:read",
    ("GET", "/api/threatmodel/asset/{asset_id}/diff"): "lymer:read",
    ("GET", "/api/threatmodel/asset/{asset_id}/export"): "lymer:read",
    ("GET", "/api/threatmodel/defectdojo/status"): "lymer:read",
    ("GET", "/api/threatmodel/asset/{asset_id}/defectdojo"): "lymer:read",
    ("POST", "/api/threatmodel/asset/{asset_id}/push-defectdojo"): "lymer:run",
    # ── Platform store / Reports (/api)
    ("GET", "/api/assets"): "reports:read",
    ("GET", "/api/assets/{asset_id}"): "reports:read",
    ("GET", "/api/assets/{asset_id}/findings"): "reports:read",
    ("DELETE", "/api/assets/{asset_id}"): "reports:manage",
    ("GET", "/api/findings"): "reports:read",
    ("GET", "/api/findings/summary"): "reports:read",
    ("GET", "/api/posture"): "reports:read",
    ("GET", "/api/findings/{finding_id}"): "reports:read",
    ("GET", "/api/findings/{finding_id}/history"): "reports:read",
    ("POST", "/api/findings"): "reports:manage",
    ("PATCH", "/api/findings/{finding_id}"): "reports:manage",
    ("DELETE", "/api/store"): "reports:manage",
    # ── Inline platform config / model registry (app.py)
    ("GET", "/api/defectdojo/validate"): "platform:config_read",
    ("GET", "/api/config"): "platform:config_read",
    ("PUT", "/api/config"): "platform:config_write",
    ("GET", "/api/models"): "platform:config_read",
    ("POST", "/api/models/lookup"): "platform:config_read",
    ("POST", "/api/models"): "platform:config_write",
    ("DELETE", "/api/models/{model_id:path}"): "platform:config_write",
    # ── Connectors (/api/connectors) — cross-account egress relays. Admin owns the
    # record + scope (manage); the connector agent only registers + heartbeats.
    ("GET", "/api/connectors"): "connector:read",
    ("POST", "/api/connectors"): "connector:manage",
    ("PUT", "/api/connectors/{name}"): "connector:manage",
    ("DELETE", "/api/connectors/{name}"): "connector:manage",
    ("POST", "/api/connectors/{name}/register"): "connector:register",
    ("POST", "/api/connectors/{name}/heartbeat"): "connector:heartbeat",
}

# Longest-prefix fallback for any route that isn't explicitly mapped — fail SAFE
# (require at least the module's read, or admin if the surface is unknown).
_PREFIX_CAPS: tuple[tuple[str, str], ...] = (
    ("/api/scans", "penthound:read"),
    ("/api/connectors", "connector:read"),
    ("/api/threatmodel", "lymer:read"),
    ("/api/store", "reports:manage"),
    ("/api/assets", "reports:read"),
    ("/api/findings", "reports:read"),
    ("/api/posture", "reports:read"),
    ("/api/config", "platform:config_read"),
    ("/api/models", "platform:config_write"),
)


def _fallback_cap(path: str) -> str:
    best = ""
    cap = "platform:admin"  # unknown surface → admin-only (fail closed)
    for prefix, prefix_cap in _PREFIX_CAPS:
        if path.startswith(prefix) and len(prefix) > len(best):
            best, cap = prefix, prefix_cap
    return cap


def required_capability(method: str, path: str) -> str:
    method = "GET" if method.upper() == "HEAD" else method.upper()
    mapped = ROUTE_CAPS.get((method, path))
    if mapped is not None:
        return mapped
    cap = _fallback_cap(path)
    logger.warning("RBAC: unmapped route %s %s → defaulting to %s", method, path, cap)
    return cap


def enforce(
    request: Request,
    principal: Principal = Depends(get_current_principal),  # noqa: B008
) -> Principal:
    """Require the capability the current route maps to; 401 (via the sub-dep) if
    unauthenticated, 403 if authenticated but lacking the capability."""
    route = request.scope.get("route")
    path = getattr(route, "path", None) or request.url.path
    cap = required_capability(request.method, path)
    if not principal.has(cap):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Missing capability: {cap}",
        )
    return principal
