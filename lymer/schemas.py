"""Data model for Lymer threat models.

Kept deliberately flat for P0 — a system decomposition plus a STRIDE-driven,
risk-ranked threat register. P1 expands this into a full DFD graph (see
docs/lymer-plan.md).
"""

import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator


StrideCategory = Literal[
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
]
Severity = Literal["critical", "high", "medium", "low", "info"]
Level = Literal["high", "medium", "low"]
# Closed DFD element set (Phase 2). Loose model/legacy values are coerced into it.
DfdKind = Literal["external_entity", "process", "data_store", "data_flow"]


def coerce_kind(value: object) -> DfdKind:
    """Map a loose component kind onto the closed DFD element set."""
    s = re.sub(r"[\s_\-]+", " ", str(value or "").strip().lower()).strip()
    if s in {"external entity", "entity", "external", "actor", "user", "client", "third party"}:
        return "external_entity"
    if s in {"data store", "datastore", "store", "database", "db", "cache", "queue", "bucket"}:
        return "data_store"
    if s in {"data flow", "flow", "dataflow"}:
        return "data_flow"
    # processes, services, apps, apis, functions, and anything unrecognized.
    return "process"


# Closed data-classification set. Drives grounded severity (worst-classified data a
# threat reaches nudges impact); "" means unknown / not yet classified.
DataClassification = Literal["", "public", "internal", "confidential", "restricted"]


def coerce_data_classification(value: object) -> DataClassification:
    """Map a loose data-classification label onto the closed set (unknown -> '')."""
    s = re.sub(r"[\s_\-]+", " ", str(value or "").strip().lower()).strip()
    if s in {"public", "open"}:
        return "public"
    if s in {"internal", "internal only", "private"}:
        return "internal"
    if s in {"confidential", "sensitive", "pii", "personal", "secret"}:
        return "confidential"
    if s in {"restricted", "highly confidential", "regulated", "top secret", "biometric"}:
        return "restricted"
    return ""


class Component(BaseModel):
    name: str
    kind: DfdKind = Field(
        default="process",
        description="external_entity | process | data_store | data_flow",
    )
    description: str = ""
    # Trust zone this component lives in — usually a TrustBoundary name,
    # or something like "Internet" / "External". Drives the system map.
    zone: str = ""
    # Sensitivity of the data this component handles; coerced onto a closed set.
    # "" when the model didn't classify it. Feeds grounded severity (P2).
    data_classification: DataClassification = Field(default="")

    @field_validator("kind", mode="before")
    @classmethod
    def _coerce_kind(cls, v: object) -> str:
        return coerce_kind(v)

    @field_validator("data_classification", mode="before")
    @classmethod
    def _coerce_data_classification(cls, v: object) -> str:
        return coerce_data_classification(v)


class TrustBoundary(BaseModel):
    name: str
    description: str = ""


class DataFlow(BaseModel):
    source: str = Field(description="Name of the source component")
    target: str = Field(description="Name of the target component")
    label: str = Field(default="", description="What flows, e.g. 'JWT', 'SQL'")
    # Phase 2: computed server-side from the endpoints' zones, so persistence,
    # export, and the Penthound seed all see the boundary-crossing flows (the
    # threat-relevant ones) without re-deriving them in the browser.
    source_zone: str = ""
    target_zone: str = ""
    crosses_boundary: bool = False


class Evidence(BaseModel):
    """A citation grounding a threat in the source it was derived from.

    ``locator`` is a file:line, section anchor, or quoted snippet. ``verified`` is set
    by anchor validation (Phase 5) — advisory/False until then. Kept flat and optional
    so old snapshots (which have none) deserialize with an empty list.
    """

    source: str = ""
    locator: str = ""
    verified: bool = False


class Threat(BaseModel):
    # Stable identity across re-models: sha of component + stride + normalized
    # title, computed by the engine. Drives diff, status carry-over, and Penthound
    # correlation. Empty until the engine normalizes the threat.
    stable_id: str = ""
    title: str
    component: str = Field(description="Name of the component/flow this threat targets")
    stride: StrideCategory
    description: str
    attack_scenario: str = ""
    likelihood: Level = "medium"
    impact: Level = "medium"
    # Authoritative severity, COMPUTED from likelihood x impact via a fixed risk
    # matrix (see engine.risk_from_matrix) so ranking is reproducible and can't
    # contradict its own inputs.
    severity: Severity = "medium"
    # The model's own severity guess, kept for transparency and eval calibration
    # only — never used for ranking. None when the model omitted it.
    llm_severity: Severity | None = None
    # The model's original impact, retained when grounded severity (P2) bumps the
    # effective impact — so the adjustment is transparent. None unless a bump occurred.
    llm_impact: Level | None = None
    mitigations: list[str] = Field(default_factory=list)
    # Phase 3: standards references, validated against bundled allowlists in
    # engine._normalize (unknown ids dropped). Empty by default / back-compat.
    cwe: list[str] = Field(default_factory=list)
    capec: list[str] = Field(default_factory=list)
    attack: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    # Whether Penthound could realistically validate this by active testing.
    penthound_testable: bool = False
    rationale: str = ""
    # Source citations grounding this threat (Phase 5). Empty by default / back-compat;
    # sanitized coerce-or-drop in engine._normalize so one malformed item can't discard
    # the whole model.
    evidence: list["Evidence"] = Field(default_factory=list)
    # Reconciliation verifier (Phase 6, flag-gated, opt-in). Set by lymer.reconcile
    # when a semantic verifier compared this fresh threat against the prior register:
    #  - merged_from: the prior threat's stable_id this one was judged to BE (reworded).
    #    When set, the engine-computed stable_id above was remapped onto it BEFORE persist,
    #    so triage/identity carry over and the re-model diff shows no churn. Empty otherwise.
    #  - disputed / dispute_reason: the verifier judged this not a real/distinct threat.
    #    Kept-and-flagged by default (recall-first) — only dropped when the drop flag is on.
    # All default empty/False so pre-reconcile snapshots deserialize unchanged.
    merged_from: str = ""
    disputed: bool = False
    dispute_reason: str = ""


CoverageStatus = Literal["enumerated", "not_applicable", "gap"]


class CoverageCell(BaseModel):
    """One cell of the STRIDE-per-element coverage matrix (Phase 2), computed by
    the engine: was this (component, STRIDE category) enumerated, deliberately
    not-applicable, or an uncovered gap?"""

    component: str
    stride: StrideCategory
    status: CoverageStatus = "gap"
    note: str = ""


class AttackPath(BaseModel):
    """A multi-step kill-chain (Phase 5): an end-to-end route an attacker chains
    from the register's threats. ``steps`` are threat stable_ids (the model emits
    titles; engine._enrich resolves them to ids and drops dangling references)."""

    name: str
    objective: str = ""
    steps: list[str] = Field(default_factory=list)


class ThreatModelResult(BaseModel):
    name: str
    summary: str
    # Phase 2: explicit framing so severities aren't ungrounded guesses.
    assumptions: list[str] = Field(default_factory=list)
    out_of_scope: list[str] = Field(default_factory=list)
    components: list[Component] = Field(default_factory=list)
    trust_boundaries: list[TrustBoundary] = Field(default_factory=list)
    data_flows: list[DataFlow] = Field(default_factory=list)
    threats: list[Threat] = Field(default_factory=list)
    # Phase 2: STRIDE-per-element coverage matrix + quality counters, both
    # computed in engine._normalize so under-coverage is visible, not invisible.
    coverage: list[CoverageCell] = Field(default_factory=list)
    model_quality: dict[str, int] = Field(default_factory=dict)
    # Per-stage telemetry (latency ms, fan-out counts, sample_n…). A SEPARATE dict
    # from model_quality because that one is int-typed; timings are floats. Empty on
    # the single-call path; populated once the staged pipeline (P3+) runs.
    stage_stats: dict[str, float] = Field(default_factory=dict)
    # Phase 5: end-to-end kill-chains over the register's threats.
    attack_paths: list[AttackPath] = Field(default_factory=list)
    # Which generation path produced this model: "single" | "critique" | "staged".
    # Lets a re-model that switched pipelines surface as a reviewable transition rather
    # than a silent stable_id reshuffle. Defaults "single" for back-compat.
    pipeline: str = "single"
    # Set once the model is persisted to the shared store.
    asset_id: str | None = None
