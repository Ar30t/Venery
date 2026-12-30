"""Connector registry — cross-account egress relays.

A *connector* is an agent deployed in a target account that dials outbound to this
control plane, authenticates with a per-connector API key (role ``connector``), and
reports its WireGuard public key + liveness. A scan references a connector by name to
relay its sandbox egress into that account.

Security model — scope is admin-owned, not self-declared:
- an **admin** (``connector:manage``) creates the connector record *and its allowlisted
  target scope* (``create``/``update``);
- the **connector agent** (``connector:register`` / ``connector:heartbeat``) only
  ``register``s its WG pubkey + endpoint against that pre-existing record and
  ``heartbeat``s — it can never set or widen its own scope.

The scope is a hard boundary: enforced here at scan admission (``scope_allows``) and
again at the connector's NAT. Persists to ``~/.penthound/connectors.json`` (0600),
mirroring ``roles.py`` / ``api_keys.py``.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import re
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse


if TYPE_CHECKING:
    from pathlib import Path

from penthound.config import Config


class ConnectorError(Exception):
    """Raised for invalid connector definitions or unknown-connector operations."""


_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,38}$")
# WireGuard public key: 32 bytes, base64 → 44 chars ending in '='. Loose but catches junk.
_WG_PUBKEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _normalize_cidrs(cidrs: list[str]) -> list[str]:
    out: list[str] = []
    for c in cidrs:
        try:
            out.append(str(ipaddress.ip_network(c.strip(), strict=False)))
        except ValueError as e:
            raise ConnectorError(f"Invalid target CIDR {c!r}: {e}") from e
    return out


def _target_host(target: str) -> str:
    """Extract the host/ip from a target string (URL, host[:port], or bare ip)."""
    t = target.strip()
    if "://" in t:
        return (urlparse(t).hostname or "").lower()
    # host[:port] or ip[:port] — strip a trailing :port but keep IPv6 in brackets
    if t.startswith("["):  # [ipv6]:port
        return t[1 : t.index("]")].lower() if "]" in t else t.lower()
    if t.count(":") == 1:  # host:port (not IPv6)
        t = t.split(":", 1)[0]
    return t.lower()


@dataclass
class ConnectorRecord:
    name: str  # slug = the connector_id a scan references
    label: str
    scope_cidrs: list[str] = field(default_factory=list)  # admin-set allowlist (hard scope)
    scope_hosts: list[str] = field(default_factory=list)  # exact host, or ".suffix" for a subtree
    wg_pubkey: str = ""  # reported by the agent on register
    endpoint: str = ""  # agent-reported outbound endpoint hint (informational)
    created_by: str = ""  # principal.subject that created it (admin)
    created_at: str = ""
    registered_at: str = ""  # last time the agent registered its pubkey
    last_seen: str = ""  # last heartbeat

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)

    def scope_allows(self, target: str) -> bool:
        """Whether ``target`` (URL/host/ip) falls within this connector's allowlist."""
        host = _target_host(target)
        if not host:
            return False
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None:
            for cidr in self.scope_cidrs:
                with contextlib.suppress(ValueError):
                    if ip in ipaddress.ip_network(cidr, strict=False):
                        return True
            return False
        # hostname: exact match, or a ".suffix" entry matching this host / subdomains
        for entry in self.scope_hosts:
            e = entry.strip().lower()
            if not e:
                continue
            if e.startswith("."):
                if host == e[1:] or host.endswith(e):
                    return True
            elif host == e:
                return True
        return False


class ConnectorRegistry:
    """Thread-safe store of connector records."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path or (Config.config_dir() / "connectors.json")
        self._lock = threading.Lock()

    def _load(self) -> list[ConnectorRecord]:
        if not self._path.exists():
            return []
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            raw = data.get("connectors", []) if isinstance(data, dict) else []
        except (json.JSONDecodeError, OSError):
            return []
        records: list[ConnectorRecord] = []
        for item in raw:
            if not isinstance(item, dict) or not item.get("name"):
                continue
            records.append(
                ConnectorRecord(
                    name=str(item["name"]),
                    label=str(item.get("label", item["name"])),
                    scope_cidrs=[str(c) for c in item.get("scope_cidrs", [])],
                    scope_hosts=[str(h) for h in item.get("scope_hosts", [])],
                    wg_pubkey=str(item.get("wg_pubkey", "")),
                    endpoint=str(item.get("endpoint", "")),
                    created_by=str(item.get("created_by", "")),
                    created_at=str(item.get("created_at", "")),
                    registered_at=str(item.get("registered_at", "")),
                    last_seen=str(item.get("last_seen", "")),
                )
            )
        return records

    def _save(self, records: list[ConnectorRecord]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"version": 1, "connectors": [r.to_dict() for r in records]}
        self._path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        with contextlib.suppress(OSError):
            self._path.chmod(0o600)

    def list_connectors(self) -> list[ConnectorRecord]:
        with self._lock:
            return self._load()

    def get(self, name: str) -> ConnectorRecord | None:
        return next((r for r in self.list_connectors() if r.name == name), None)

    # ── admin (connector:manage) ──────────────────────────────────────────────
    def create(
        self,
        name: str,
        label: str,
        *,
        scope_cidrs: list[str] | None = None,
        scope_hosts: list[str] | None = None,
        created_by: str = "",
    ) -> ConnectorRecord:
        if not _NAME_RE.match(name):
            raise ConnectorError(
                f"Invalid connector name {name!r}: 2-39 chars [a-z0-9_-], start alphanumeric."
            )
        if not label.strip():
            raise ConnectorError("Connector label is required.")
        cidrs = _normalize_cidrs(scope_cidrs or [])
        hosts = [h.strip().lower() for h in (scope_hosts or []) if h.strip()]
        if not cidrs and not hosts:
            raise ConnectorError("A connector needs at least one scope CIDR or host.")
        rec = ConnectorRecord(
            name=name,
            label=label,
            scope_cidrs=cidrs,
            scope_hosts=hosts,
            created_by=created_by,
            created_at=_now(),
        )
        with self._lock:
            records = self._load()
            if any(r.name == name for r in records):
                raise ConnectorError(f"Connector {name!r} already exists.")
            records.append(rec)
            self._save(records)
        return rec

    def update_scope(
        self,
        name: str,
        *,
        scope_cidrs: list[str] | None = None,
        scope_hosts: list[str] | None = None,
        label: str | None = None,
    ) -> ConnectorRecord:
        with self._lock:
            records = self._load()
            rec = next((r for r in records if r.name == name), None)
            if rec is None:
                raise ConnectorError(f"Connector {name!r} not found.")
            if scope_cidrs is not None:
                rec.scope_cidrs = _normalize_cidrs(scope_cidrs)
            if scope_hosts is not None:
                rec.scope_hosts = [h.strip().lower() for h in scope_hosts if h.strip()]
            if label is not None and label.strip():
                rec.label = label
            if not rec.scope_cidrs and not rec.scope_hosts:
                raise ConnectorError("A connector needs at least one scope CIDR or host.")
            self._save(records)
        return rec

    def delete(self, name: str) -> None:
        with self._lock:
            records = self._load()
            if not any(r.name == name for r in records):
                raise ConnectorError(f"Connector {name!r} not found.")
            self._save([r for r in records if r.name != name])

    # ── connector agent (connector:register / connector:heartbeat) ────────────
    def register(self, name: str, *, wg_pubkey: str, endpoint: str = "") -> ConnectorRecord:
        """Agent reports its WG pubkey + endpoint against an admin-created record.

        Never sets scope — the record (and its scope) must already exist.
        """
        if not _WG_PUBKEY_RE.match(wg_pubkey.strip()):
            raise ConnectorError("Invalid WireGuard public key.")
        with self._lock:
            records = self._load()
            rec = next((r for r in records if r.name == name), None)
            if rec is None:
                raise ConnectorError(
                    f"Connector {name!r} is not provisioned. An admin must create it first."
                )
            rec.wg_pubkey = wg_pubkey.strip()
            rec.endpoint = endpoint.strip()
            rec.registered_at = _now()
            rec.last_seen = rec.registered_at
            self._save(records)
        return rec

    def heartbeat(self, name: str) -> ConnectorRecord:
        with self._lock:
            records = self._load()
            rec = next((r for r in records if r.name == name), None)
            if rec is None:
                raise ConnectorError(f"Connector {name!r} not found.")
            rec.last_seen = _now()
            self._save(records)
        return rec


# Process-wide default registry (points at ~/.penthound). Tests pass their own.
connector_registry = ConnectorRegistry()
