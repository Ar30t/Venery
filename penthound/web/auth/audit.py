"""Structured security audit trail (Phase A).

Emits one JSON line to the ``penthound.audit`` logger (→ stdout → your log aggregator)
for every state-changing request and every authorization denial, attributed to the
resolved Principal and the capability the route required. Reads that succeed are not
logged (keeps the trail signal-dense); request bodies are never logged (they can carry
secrets — e.g. a config PUT).

Optional-until-configured: defaults on once auth is configured, off otherwise; force
either way with ``PENTHOUND_AUDIT_ENABLED``.
"""

from __future__ import annotations

import json
import logging
import threading
import uuid
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from penthound.config import Config

from .dependencies import auth_configured
from .enforcement import ROUTE_CAPS


if TYPE_CHECKING:
    from fastapi import Request

    from .principal import Principal

logger = logging.getLogger("penthound.audit")

# Persistent sink for the in-app view (Phase B). cwd is PENTHOUND_DATA_DIR on EKS
# (chdir at boot), so this lands on the durable EFS volume, alongside penthound_runs.
_file_lock = threading.Lock()


def _audit_file() -> Path:
    return Path.cwd() / "audit" / "audit.jsonl"


def _append_to_file(line: str) -> None:
    try:
        path = _audit_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        with _file_lock, path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        logger.debug("audit file append failed", exc_info=True)


def read_recent(limit: int = 100) -> list[dict[str, Any]]:
    """Most-recent audit events (newest first) for the admin Audit view."""
    path = _audit_file()
    if not path.exists():
        return []
    try:
        with path.open("r", encoding="utf-8") as f:
            tail = deque(f, maxlen=max(1, limit))  # memory-bounded even for a big file
    except OSError:
        return []
    events: list[dict[str, Any]] = []
    for line in tail:
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    events.reverse()
    return events


# State-changing methods are always audited; reads only when denied.
_MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
_TRUTHY = {"1", "true", "yes", "on"}


def audit_enabled() -> bool:
    flag = Config.get("penthound_audit_enabled")
    if flag is not None and str(flag).strip() != "":
        return str(flag).strip().lower() in _TRUTHY
    return auth_configured()  # default: on once auth is enforced


def _client_ip(request: Request) -> str | None:
    # Behind Traefik/ALB the real client is the first hop in X-Forwarded-For;
    # fall back to X-Real-Ip, then the direct peer.
    # NOTE: if the ingress LB SNATs the source (Service/externalTrafficPolicy:
    # Cluster), every value here is an internal cluster IP — the real client IP was
    # dropped before the request reached us and must be preserved at the ingress.
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        first = fwd.split(",")[0].strip()
        if first:
            return first
    real = request.headers.get("x-real-ip")
    if real and real.strip():
        return real.strip()
    return request.client.host if request.client else None


def _outcome(status: int) -> str:
    if 200 <= status < 300:
        return "allowed"
    if status in (401, 403):
        return "denied"
    return "error"


def record(request: Request, status: int) -> None:
    """Emit an audit event for this request if it's state-changing or a denial."""
    method = request.method.upper()
    denied = status in (401, 403)
    if method not in _MUTATING and not denied:
        return  # a successful read — not audited
    if not audit_enabled():
        return

    route = request.scope.get("route")
    # Concrete path (records WHICH resource was acted on — e.g. the scan id);
    # the route template drives the capability lookup and SIEM grouping. Query
    # string is deliberately dropped — it can carry secrets (tokens, ws-tickets).
    template = getattr(route, "path", None) or request.url.path
    path = request.url.path
    # get_current_principal stashes the caller here on success; absent on a 401
    # (rejected before resolution) → the attempt is logged as anonymous.
    principal: Principal | None = getattr(request.state, "principal", None)
    actor: dict[str, Any] = (
        {
            "subject": principal.subject,
            "source": principal.source,
            "roles": list(principal.roles),
            "email": principal.email,
        }
        if principal is not None
        else {"subject": None, "source": "anonymous"}
    )

    event = {
        "event": "audit",
        "ts": datetime.now(UTC).isoformat(),
        "actor": actor,
        "method": method,
        "path": path,
        "route": template if template != path else None,
        "capability": ROUTE_CAPS.get(("GET" if method == "HEAD" else method, template)),
        "status": status,
        "outcome": _outcome(status),
        "ip": _client_ip(request),
        "request_id": request.headers.get("x-request-id") or uuid.uuid4().hex[:12],
        "user_agent": request.headers.get("user-agent"),
    }
    line = json.dumps(event, default=str)
    logger.info(line)  # stdout → log aggregator (Phase A)
    _append_to_file(line)  # EFS → in-app Audit view (Phase B)
