"""The authenticated identity and its resolved capabilities."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from .permissions import ADMIN_CAPABILITY, expand_capabilities, visible_modules


if TYPE_CHECKING:
    from .roles import RoleStore


@dataclass(frozen=True)
class Principal:
    subject: str  # stable id (OIDC sub, or "apikey:<name>", or "local")
    display_name: str
    email: str | None
    roles: tuple[str, ...]  # role names granted to this principal
    capabilities: frozenset[str]  # concrete, wildcard-expanded — enforce against this
    source: str  # "oidc" | "api_key" | "local"

    def has(self, capability: str) -> bool:
        return capability in self.capabilities

    def has_all(self, capabilities: list[str] | tuple[str, ...]) -> bool:
        return all(c in self.capabilities for c in capabilities)

    @property
    def is_admin(self) -> bool:
        return ADMIN_CAPABILITY in self.capabilities

    @property
    def visible_modules(self) -> list[str]:
        return visible_modules(self.capabilities)

    def to_public(self) -> dict[str, object]:
        """Safe representation for GET /api/auth/me — no secrets."""
        return {
            "subject": self.subject,
            "display_name": self.display_name,
            "email": self.email,
            "roles": list(self.roles),
            "capabilities": sorted(self.capabilities),
            "visible_modules": self.visible_modules,
            "is_admin": self.is_admin,
            "source": self.source,
        }


def build_principal(
    *,
    subject: str,
    display_name: str,
    email: str | None,
    role_names: list[str] | tuple[str, ...],
    source: str,
    store: RoleStore,
) -> Principal:
    """Assemble a Principal by unioning the capabilities of its granted roles.

    Unknown role names are ignored (they simply contribute nothing) so a stale
    OIDC group mapping can never crash a request — it just grants less.
    """
    raw: set[str] = set()
    resolved: list[str] = []
    for name in role_names:
        role = store.get(name)
        if role is None:
            continue
        resolved.append(role.name)
        raw.update(role.capabilities)
    return Principal(
        subject=subject,
        display_name=display_name or subject,
        email=email,
        roles=tuple(resolved),
        capabilities=expand_capabilities(raw),
        source=source,
    )


# The identity used when auth is not configured (optional-until-configured mode):
# a full-access local admin, so the app behaves exactly as it does today until an
# operator turns auth on by adding an OIDC issuer or an API key.
LOCAL_ADMIN = Principal(
    subject="local",
    display_name="Local Admin (auth disabled)",
    email=None,
    roles=("admin",),
    capabilities=expand_capabilities({"*"}),
    source="local",
)
