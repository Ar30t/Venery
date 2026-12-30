"""Short-lived, single-use tickets for authenticating WebSocket streams.

A browser can't set an ``Authorization`` header on a WebSocket handshake, so the
SPA first calls ``POST /api/auth/ws-ticket`` (authenticated normally) to mint a
ticket, then opens the stream with ``?ticket=<t>``. The ticket is bound to the
issuing Principal, expires in seconds, and is consumed on first redeem.
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from .principal import Principal

TICKET_TTL_SECONDS = 30.0


@dataclass
class _Ticket:
    principal: Principal
    expires_at: float


_tickets: dict[str, _Ticket] = {}
_lock = threading.Lock()


def _purge_expired(now: float) -> None:
    expired = [t for t, ticket in _tickets.items() if ticket.expires_at <= now]
    for t in expired:
        _tickets.pop(t, None)


def issue(principal: Principal) -> str:
    """Mint a single-use ticket for ``principal`` and return the opaque token."""
    now = time.monotonic()
    token = secrets.token_urlsafe(32)
    with _lock:
        _purge_expired(now)
        _tickets[token] = _Ticket(principal=principal, expires_at=now + TICKET_TTL_SECONDS)
    return token


def redeem(token: str) -> Principal | None:
    """Consume a ticket, returning its Principal if valid and unexpired, else None."""
    now = time.monotonic()
    with _lock:
        _purge_expired(now)
        ticket = _tickets.pop(token, None)  # pop → single use
    if ticket is None or ticket.expires_at <= now:
        return None
    return ticket.principal


def reset() -> None:
    """Clear all tickets (tests)."""
    with _lock:
        _tickets.clear()
