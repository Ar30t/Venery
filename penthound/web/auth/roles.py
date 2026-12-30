"""Customizable roles: named, admin-editable bundles of capabilities.

Three built-in presets ship (viewer / operator / admin) and cannot be deleted or
renamed, but an admin can create any number of custom roles and choose exactly
which capabilities (and therefore which modules) each grants. Custom roles persist
to ``~/.penthound/rbac_roles.json`` (0600), mirroring the config store.
"""

from __future__ import annotations

import contextlib
import json
import re
import threading
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from penthound.config import Config

from .permissions import is_valid_capability


if TYPE_CHECKING:
    from pathlib import Path


class RoleError(Exception):
    """Raised for invalid role definitions or protected-role mutations."""


_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,38}$")


@dataclass
class Role:
    name: str  # unique slug (immutable identity)
    label: str
    capabilities: list[str] = field(default_factory=list)  # may include "*" / "<mod>:*"
    description: str = ""
    builtin: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "label": self.label,
            "capabilities": list(self.capabilities),
            "description": self.description,
            "builtin": self.builtin,
        }


# Built-in presets. `admin` is superuser ("*"); operator gets every product module
# but not settings/admin; viewer is read-only across modules.
def _builtin_roles() -> list[Role]:
    modules = ("penthound", "lymer", "reports")
    module_wildcards = [f"{m}:*" for m in modules]
    module_reads = [f"{m}:read" for m in modules]
    return [
        Role(
            "admin",
            "Administrator",
            ["*"],
            "Full access, including settings, roles and API keys.",
            builtin=True,
        ),
        Role(
            "operator",
            "Operator",
            [*module_wildcards, "platform:config_read"],
            "Run and manage every module; view settings. No settings edits or user admin.",
            builtin=True,
        ),
        Role(
            "viewer",
            "Viewer",
            [*module_reads, "platform:config_read"],
            "Read-only access across all modules.",
            builtin=True,
        ),
        Role(
            "connector",
            "Connector agent",
            ["connector:register", "connector:heartbeat", "connector:read"],
            "For a cross-account connector agent's API key — register + heartbeat only.",
            builtin=True,
        ),
    ]


BUILTIN_ROLE_NAMES = frozenset(r.name for r in _builtin_roles())


def _validate(role: Role) -> None:
    if not _NAME_RE.match(role.name):
        raise RoleError(
            f"Invalid role name {role.name!r}: use 2-39 chars [a-z0-9_-], starting alphanumeric."
        )
    if not role.label.strip():
        raise RoleError("Role label is required.")
    bad = [c for c in role.capabilities if not is_valid_capability(c)]
    if bad:
        raise RoleError(f"Unknown capabilities: {', '.join(sorted(bad))}")


class RoleStore:
    """Thread-safe store merging built-in presets with persisted custom roles."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path or (Config.config_dir() / "rbac_roles.json")
        self._lock = threading.Lock()

    def _load_custom(self) -> list[Role]:
        if not self._path.exists():
            return []
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            raw = data.get("roles", []) if isinstance(data, dict) else []
        except (json.JSONDecodeError, OSError):
            return []
        roles: list[Role] = []
        for item in raw:
            if not isinstance(item, dict) or not item.get("name"):
                continue
            if item["name"] in BUILTIN_ROLE_NAMES:
                continue  # never let a stored role shadow a preset
            roles.append(
                Role(
                    name=str(item["name"]),
                    label=str(item.get("label", item["name"])),
                    # Drop capabilities of since-removed modules: they grant nothing, and
                    # keeping them would make _validate reject every later edit.
                    capabilities=[
                        str(c) for c in item.get("capabilities", []) if is_valid_capability(str(c))
                    ],
                    description=str(item.get("description", "")),
                    builtin=False,
                )
            )
        return roles

    def _save_custom(self, custom: list[Role]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"version": 1, "roles": [r.to_dict() for r in custom]}
        self._path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        with contextlib.suppress(OSError):
            self._path.chmod(0o600)

    def list_roles(self) -> list[Role]:
        with self._lock:
            return [*_builtin_roles(), *self._load_custom()]

    def get(self, name: str) -> Role | None:
        return next((r for r in self.list_roles() if r.name == name), None)

    def create(self, name: str, label: str, capabilities: list[str], description: str = "") -> Role:
        role = Role(
            name=name, label=label, capabilities=list(capabilities), description=description
        )
        _validate(role)
        with self._lock:
            if name in BUILTIN_ROLE_NAMES or any(r.name == name for r in self._load_custom()):
                raise RoleError(f"Role {name!r} already exists.")
            custom = self._load_custom()
            custom.append(role)
            self._save_custom(custom)
        return role

    def update(
        self,
        name: str,
        *,
        label: str | None = None,
        capabilities: list[str] | None = None,
        description: str | None = None,
    ) -> Role:
        if name in BUILTIN_ROLE_NAMES:
            raise RoleError(f"Built-in role {name!r} cannot be edited.")
        with self._lock:
            custom = self._load_custom()
            role = next((r for r in custom if r.name == name), None)
            if role is None:
                raise RoleError(f"Role {name!r} not found.")
            if label is not None:
                role.label = label
            if capabilities is not None:
                role.capabilities = list(capabilities)
            if description is not None:
                role.description = description
            _validate(role)
            self._save_custom(custom)
        return role

    def delete(self, name: str) -> None:
        if name in BUILTIN_ROLE_NAMES:
            raise RoleError(f"Built-in role {name!r} cannot be deleted.")
        with self._lock:
            custom = self._load_custom()
            if not any(r.name == name for r in custom):
                raise RoleError(f"Role {name!r} not found.")
            self._save_custom([r for r in custom if r.name != name])


# Process-wide default store (points at ~/.penthound). Tests pass their own.
role_store = RoleStore()
