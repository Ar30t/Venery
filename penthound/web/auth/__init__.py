"""Control-plane RBAC: capability-based, admin-customizable roles.

Auth is optional-until-configured (open until an OIDC issuer or API key is set),
then enforced via ``require(...)`` dependencies on routes. See ``permissions.py``
for the capability catalog and ``dependencies.py`` for enforcement.
"""

from __future__ import annotations

from .dependencies import (
    auth_configured,
    get_current_principal,
    require,
    require_admin,
    require_any,
    resolve_ws_principal,
)
from .enforcement import enforce
from .principal import Principal
from .router import router as auth_router


__all__ = [
    "Principal",
    "auth_configured",
    "auth_router",
    "enforce",
    "get_current_principal",
    "require",
    "require_admin",
    "require_any",
    "resolve_ws_principal",
]
