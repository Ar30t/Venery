"""The capability catalog for the control-plane RBAC.

Access is capability-based, not fixed-role-based: a role (see ``roles.py``) is
just a named bundle of capabilities, and an admin can compose any bundle. Each
capability is ``"<module>:<action>"`` — module visibility in the UI is *derived*
from the capabilities a principal holds (having any ``penthound:*`` capability makes
Penthound visible), so "what a role can do" and "which modules it sees" stay a single
source of truth.

Roles may store wildcards (``"*"`` = everything, ``"penthound:*"`` = a whole module);
``expand_capabilities`` resolves those to the concrete ids used for enforcement.
"""

from __future__ import annotations

from dataclasses import dataclass


# Product modules that can be gated. The id is the capability namespace AND the
# frontend nav/visibility key. "platform" (global settings/admin) is deliberately
# NOT here — it isn't a nav surface.
MODULES: dict[str, str] = {
    "penthound": "Penthound",
    "lymer": "Lymer",
    "reports": "Reports",
}


@dataclass(frozen=True)
class Capability:
    id: str  # "<module>:<action>"
    module: str  # a MODULES key, or "platform" for global capabilities
    action: str
    label: str
    description: str


def _c(module: str, action: str, label: str, description: str = "") -> Capability:
    return Capability(f"{module}:{action}", module, action, label, description)


# The full catalog. Kept curated (not auto-generated) so each capability maps to a
# clear set of routes when enforcement is wired on (Phase 3).
CAPABILITIES: tuple[Capability, ...] = (
    _c("penthound", "read", "View scans", "See scans, findings and live activity"),
    _c("penthound", "run", "Start scans", "Launch and rerun penetration tests (spends LLM budget)"),
    _c("penthound", "manage", "Manage scans", "Stop, delete, rerun and message agents"),
    _c("penthound", "sync", "Sync findings", "Persist scan findings into Reports"),
    _c("lymer", "read", "View threat models"),
    _c("lymer", "run", "Generate threat models"),
    _c("reports", "read", "View Reports"),
    _c("reports", "manage", "Manage findings", "Change finding status and clear the store"),
    # Connector agents — cross-account egress relays that register + heartbeat.
    # `connector` is a capability namespace, not a nav MODULE (managed under Settings).
    _c("connector", "read", "View connectors", "See registered connectors and their scope"),
    _c(
        "connector",
        "register",
        "Register connector",
        "A connector agent registers itself and its target scope",
    ),
    _c("connector", "heartbeat", "Connector heartbeat", "A connector reports liveness"),
    _c("connector", "manage", "Manage connectors", "Approve, re-scope, and remove connectors"),
    # Global / platform capabilities.
    _c("platform", "config_read", "View settings"),
    _c("platform", "config_write", "Edit settings & credentials"),
    _c("platform", "admin", "Administer access", "Manage roles and API keys"),
)

CAPABILITY_IDS: frozenset[str] = frozenset(c.id for c in CAPABILITIES)
_MODULE_NAMESPACES: frozenset[str] = frozenset(c.module for c in CAPABILITIES)

# The capability that gates role/key administration (and, by convention, superuser).
ADMIN_CAPABILITY = "platform:admin"
CONFIG_READ = "platform:config_read"
CONFIG_WRITE = "platform:config_write"


def is_valid_capability(cap: str) -> bool:
    """Whether ``cap`` is a legal entry in a role definition (concrete or wildcard)."""
    if cap == "*":
        return True
    if cap.endswith(":*"):
        return cap[:-2] in _MODULE_NAMESPACES
    return cap in CAPABILITY_IDS


def expand_capabilities(caps: list[str] | set[str] | frozenset[str]) -> frozenset[str]:
    """Resolve wildcards to the concrete capability ids used for enforcement.

    ``"*"`` → every capability; ``"<module>:*"`` → that module's capabilities.
    Unknown/invalid entries are dropped (fail-safe: they simply grant nothing).
    """
    out: set[str] = set()
    for cap in caps:
        if cap == "*":
            return CAPABILITY_IDS
        if cap.endswith(":*"):
            module = cap[:-2]
            out.update(cid for cid in CAPABILITY_IDS if cid.split(":", 1)[0] == module)
        elif cap in CAPABILITY_IDS:
            out.add(cap)
    return frozenset(out)


def visible_modules(concrete_caps: frozenset[str] | set[str]) -> list[str]:
    """The nav modules a principal can see — any module it holds ≥1 capability for,
    in the catalog's declared order."""
    held = {cid.split(":", 1)[0] for cid in concrete_caps}
    return [m for m in MODULES if m in held]


def catalog() -> dict[str, object]:
    """Serializable capability catalog for the role-editor UI."""
    return {
        "modules": [{"id": mid, "label": label} for mid, label in MODULES.items()],
        "capabilities": [
            {
                "id": c.id,
                "module": c.module,
                "action": c.action,
                "label": c.label,
                "description": c.description,
            }
            for c in CAPABILITIES
        ],
    }
