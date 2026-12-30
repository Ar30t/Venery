"""First-class exploit-chain representation for Penthound findings.

Penthound findings are flat today: a chained kill-chain (e.g. SSRF → controllable
JSON → deserialization RCE, the XBEN-082 path) is strictly worse than any single
step, but severity ignores that. This module mirrors Lymer's ``AttackPath``
(``lymer/schemas.py``) on the runtime/pentest side: an :class:`ExploitNode`
per confirmed finding (with pre/postconditions + capability gained) and an
:class:`AttackChain` linking them in order, with a deterministic **chain severity
uplift** so the chain reports higher than its parts.

Pure and deterministic — no I/O. The tracer persists chains and the
``report_attack_chain`` tool lets the agent declare them at scan time.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


Severity = Literal["critical", "high", "medium", "low", "info"]

# Same ordering Lymer uses (lymer/engine.py:52) so the two sides agree.
SEVERITY_RANK: dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_RANK_TO_BAND: dict[int, Severity] = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}


class ExploitNode(BaseModel):
    """One confirmed exploit/finding as a node in a chain, with chaining semantics."""

    id: str  # the finding/report id (e.g. "vuln-0001")
    title: str = ""
    severity: Severity = "info"
    cwe: str | None = None
    attack: list[str] = Field(default_factory=list)  # ATT&CK technique ids, e.g. ["T1190"]
    preconditions: list[str] = Field(default_factory=list)  # capabilities this step needs
    capability_gained: list[str] = Field(default_factory=list)  # capabilities it unlocks
    prerequisite_ids: list[str] = Field(default_factory=list)  # finding ids that must fire first
    stable_id: str | None = None  # correlation key back to the threat model


class AttackChain(BaseModel):
    """A multi-step, confirmed exploit chain (the runtime analogue of AttackPath)."""

    chain_id: str
    name: str
    objective: str = ""
    steps: list[str] = Field(default_factory=list)  # finding ids, in execution order
    base_severity: Severity = "info"  # worst single step
    chain_severity: Severity = "info"  # uplifted for the chain
    uplift_justification: str = ""
    attack_tactics: list[str] = Field(default_factory=list)  # union of steps' ATT&CK ids
    scan_id: str | None = None


def _band(severity: str) -> str:
    s = str(severity or "").lower().strip()
    return s if s in SEVERITY_RANK else "info"


def chain_severity_uplift(step_severities: list[str]) -> tuple[Severity, str]:
    """Deterministic chain severity: the worst step, uplifted one band for a real chain.

    A chain of ≥2 exploits is strictly worse than its worst single step, so it is
    promoted one severity band (capped at ``critical``). A single step (or none) is not
    a chain and is returned unchanged. Returns ``(chain_severity, justification)``.
    """
    bands = [_band(s) for s in step_severities]
    bands = [b for b in bands if b in SEVERITY_RANK]
    if not bands:
        return "info", "no scored steps"
    base = max(bands, key=lambda b: SEVERITY_RANK[b])
    if len(bands) < 2:
        return base, "single step — no chain uplift"  # type: ignore[return-value]
    uplifted = _RANK_TO_BAND[min(SEVERITY_RANK[base] + 1, SEVERITY_RANK["critical"])]
    if uplifted == base:
        return base, f"{len(bands)}-step chain already at max severity ({base})"  # type: ignore[return-value]
    return uplifted, f"{len(bands)}-step chain uplifts {base} -> {uplifted}"


def build_attack_chain(
    chain_id: str,
    name: str,
    objective: str,
    nodes: list[ExploitNode],
    scan_id: str | None = None,
) -> AttackChain:
    """Assemble an :class:`AttackChain` from ordered nodes, computing severity + tactics."""
    sevs = [n.severity for n in nodes]
    chain_sev, justification = chain_severity_uplift(sevs)
    base = max(sevs, key=lambda b: SEVERITY_RANK.get(_band(b), 0)) if sevs else "info"
    tactics = sorted({t for n in nodes for t in n.attack if t})
    return AttackChain(
        chain_id=chain_id,
        name=name,
        objective=objective,
        steps=[n.id for n in nodes],
        base_severity=base,  # type: ignore[arg-type]
        chain_severity=chain_sev,
        uplift_justification=justification,
        attack_tactics=tactics,
        scan_id=scan_id,
    )
