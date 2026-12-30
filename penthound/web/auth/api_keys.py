"""Service (machine) API keys — a non-interactive auth source for CI and scripts.

Each key is bound to exactly one role. Secrets are shown once at creation and only
their SHA-256 is persisted (``~/.penthound/rbac_api_keys.json``, 0600) — the plaintext
is never stored or returned. A single bootstrap admin key can also be supplied via
``PENTHOUND_ADMIN_API_KEY`` so the very first admin can log in and create the rest.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import secrets
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from penthound.config import Config

from .principal import Principal, build_principal
from .roles import RoleStore, role_store


if TYPE_CHECKING:
    from pathlib import Path


KEY_PREFIX = "pwn_"  # human-recognizable, and lets us route Bearer tokens quickly
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{1,48}$")


class ApiKeyError(Exception):
    """Raised for invalid API-key definitions."""


def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


@dataclass
class ApiKeyRecord:
    name: str
    role: str
    hash: str
    created_at: str

    def to_metadata(self) -> dict[str, Any]:  # never includes the secret/hash
        return {"name": self.name, "role": self.role, "created_at": self.created_at}


class ApiKeyStore:
    """Thread-safe store of hashed service keys."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path or (Config.config_dir() / "rbac_api_keys.json")
        self._lock = threading.Lock()

    def _load(self) -> list[ApiKeyRecord]:
        if not self._path.exists():
            return []
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            raw = data.get("keys", []) if isinstance(data, dict) else []
        except (json.JSONDecodeError, OSError):
            return []
        return [
            ApiKeyRecord(
                name=str(item["name"]),
                role=str(item.get("role", "viewer")),
                hash=str(item["hash"]),
                created_at=str(item.get("created_at", "")),
            )
            for item in raw
            if isinstance(item, dict) and item.get("name") and item.get("hash")
        ]

    def _save(self, records: list[ApiKeyRecord]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"version": 1, "keys": [r.__dict__ for r in records]}
        self._path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        with contextlib.suppress(OSError):
            self._path.chmod(0o600)

    def list_metadata(self) -> list[dict[str, Any]]:
        with self._lock:
            return [r.to_metadata() for r in self._load()]

    def has_keys(self) -> bool:
        with self._lock:
            return bool(self._load())

    def create(self, name: str, role: str, *, roles: RoleStore) -> tuple[ApiKeyRecord, str]:
        """Create a key, returning (record, plaintext_secret). Secret is shown once."""
        if not _NAME_RE.match(name):
            raise ApiKeyError(f"Invalid key name {name!r}.")
        if roles.get(role) is None:
            raise ApiKeyError(f"Unknown role {role!r}.")
        with self._lock:
            records = self._load()
            if any(r.name == name for r in records):
                raise ApiKeyError(f"Key {name!r} already exists.")
            secret = KEY_PREFIX + secrets.token_urlsafe(32)
            record = ApiKeyRecord(
                name=name,
                role=role,
                hash=_hash(secret),
                created_at=datetime.now(UTC).isoformat(),
            )
            records.append(record)
            self._save(records)
        return record, secret

    def delete(self, name: str) -> None:
        with self._lock:
            records = self._load()
            if not any(r.name == name for r in records):
                raise ApiKeyError(f"Key {name!r} not found.")
            self._save([r for r in records if r.name != name])

    def resolve(self, secret: str, *, roles: RoleStore) -> Principal | None:
        """Return the Principal for a presented secret, or None if it doesn't match."""
        digest = _hash(secret)
        with self._lock:
            records = self._load()
        for r in records:
            # hash comparison is already constant-time-ish; compare_digest for safety
            if secrets.compare_digest(r.hash, digest):
                return build_principal(
                    subject=f"apikey:{r.name}",
                    display_name=f"{r.name} (API key)",
                    email=None,
                    role_names=[r.role],
                    source="api_key",
                    store=roles,
                )
        return None


api_key_store = ApiKeyStore()


def _bootstrap_admin_principal(secret: str, *, roles: RoleStore) -> Principal | None:
    """Match the PENTHOUND_ADMIN_API_KEY bootstrap secret (env-only, role=admin)."""
    configured = Config.get("penthound_admin_api_key")
    if configured and secrets.compare_digest(str(configured), secret):
        return build_principal(
            subject="apikey:bootstrap-admin",
            display_name="Bootstrap Admin (API key)",
            email=None,
            role_names=["admin"],
            source="api_key",
            store=roles,
        )
    return None


def principal_from_api_key(
    secret: str, *, roles: RoleStore | None = None, store: ApiKeyStore | None = None
) -> Principal | None:
    """Resolve a presented secret against the bootstrap env key, then the store."""
    roles = roles or role_store
    store = store or api_key_store
    return _bootstrap_admin_principal(secret, roles=roles) or store.resolve(secret, roles=roles)


def api_keys_configured(store: ApiKeyStore | None = None) -> bool:
    """Whether any service key exists (bootstrap env key or stored keys)."""
    store = store or api_key_store
    return bool(Config.get("penthound_admin_api_key")) or store.has_keys()
