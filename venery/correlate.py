"""Correlate confirmed pentest findings with predicted threats.

Two-tier match, strongest first:
1. **stable_id / cwe|endpoint join** — when a predicted (Lymer) and a confirmed
   (Penthound) finding describe the same vuln at the same place they share a correlation key
   (an explicit ``stable_id``, else a derived ``CWE|endpoint`` from metadata), so they join
   deterministically.
2. **Keyword overlap fallback** — for findings without a shared key, fall back to the
   conservative vulnerability-class keyword match.

Deliberately conservative: a wrong "confirmed" is worse than a missed match, and statuses
remain editable in Reports.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from venery.models import Finding


logger = logging.getLogger(__name__)

# Vulnerability-class vocabulary shared between threat models and pentest findings.
VULN_KEYWORDS = frozenset(
    {
        "injection",
        "sql",
        "xss",
        "csrf",
        "ssrf",
        "idor",
        "auth",
        "authentication",
        "authorization",
        "session",
        "rce",
        "traversal",
        "deserialization",
        "privilege",
        "escalation",
        "secret",
        "credential",
        "disclosure",
        "exposure",
        "tampering",
        "spoofing",
        "repudiation",
        "redirect",
        "upload",
        "xxe",
        "ldap",
        "command",
        "denial",
        "dos",
        "ratelimit",
        "cors",
        "jwt",
        "token",
    }
)


def keywords(text: str) -> set[str]:
    low = text.lower()
    return {k for k in VULN_KEYWORDS if k in low}


def correlation_key(f: Finding) -> str | None:
    """A deterministic cross-system join key, or None when neither side is available.

    Prefers an explicit ``stable_id``; otherwise derives ``CWE|endpoint`` from metadata so
    the same vuln-class at the same location matches whether predicted or confirmed.
    """
    if f.stable_id:
        return f.stable_id
    md = f.metadata or {}
    cwe = str(md.get("cwe") or "").upper().strip()
    endpoint = str(md.get("endpoint") or "").lower().strip()
    if cwe or endpoint:
        return f"{cwe}|{endpoint}"
    return None


def correlate(predicted: list[Finding], confirmed: list[Finding]) -> list[str]:
    """Return ids of predicted findings confirmed by a pentest finding.

    A predicted finding matches when it shares a correlation key with a confirmed finding
    (deterministic), OR — as a fallback — when their vulnerability-class keywords overlap.
    """
    confirmed_keys = {k for k in (correlation_key(f) for f in confirmed) if k}
    confirmed_kw: set[str] = set()
    for f in confirmed:
        confirmed_kw |= keywords(f"{f.title} {f.category} {f.description}")

    matched: list[str] = []
    for p in predicted:
        pk = correlation_key(p)
        by_key = bool(pk and pk in confirmed_keys)
        by_keyword = bool(confirmed_kw and keywords(f"{p.title} {p.category}") & confirmed_kw)
        if by_key or by_keyword:
            # Observability: which tier matched. A dormant deterministic tier (everything
            # matching via 'keyword') is exactly the failure this loop's fix addresses.
            if by_key and p.stable_id:
                tier = "stable_id"
            elif by_key:
                tier = "cwe|endpoint"
            else:
                tier = "keyword"
            logger.debug("correlate: predicted %s confirmed via %s tier", p.id, tier)
            matched.append(p.id)
    return matched
