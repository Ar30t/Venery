"""Shared cross-module data model for the Venery Security platform."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


# What a finding/threat targets. Deliberately broad so every module fits.
AssetKind = Literal[
    "repo",
    "url",
    "cluster",
    "namespace",
    "workload",
    "system",
    "device",
    "account",
    "saas_app",
    "cloud_resource",
    "domain",
    "other",
]
Source = Literal[
    "lymer",
    "penthound",
    # Removed modules: nothing writes these any more, but existing stores hold rows
    # with them and every row is validated on load.
    "hardlimits",
    "identitystripper",
    "caught4k",
    "domainguard",
    "dlp",
    "aigateway",
    "cspm",
    "manual",
]
Severity = Literal["critical", "high", "medium", "low", "info"]
# Lifecycle that the cross-module loop drives:
# predicted (Lymer) -> open -> confirmed/refuted (Penthound) -> mitigated/fixed.
Status = Literal[
    "predicted",
    "open",
    "confirmed",
    "refuted",
    "mitigated",
    "fixed",
    # Was in a prior model but absent from the latest re-model — kept (not deleted)
    # so a human confirms retirement before its verdict is lost. See lymer.api.
    "retired-pending-review",
]


FindingEventKind = Literal["seen", "not_seen", "status"]


class FindingEvent(BaseModel):
    """One entry in a finding's history. ``at`` is the scan's start for scan events."""

    at: str
    event: FindingEventKind
    scan_id: str | None = None  # None when a person made the change
    detail: str = ""  # "old → new" for status events


class Asset(BaseModel):
    id: str
    kind: AssetKind = "system"
    identifier: str  # stable natural key (repo url, namespace, system name…)
    name: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""


class Finding(BaseModel):
    id: str
    asset_id: str | None = None
    source: Source = "manual"
    category: str = ""  # STRIDE category, vuln class, policy name…
    title: str
    severity: Severity = "medium"
    status: Status = "open"
    description: str = ""
    # Cross-system correlation key: when a predicted (Lymer) and a confirmed (Penthound)
    # finding describe the same vuln, they carry the same stable_id, so correlate() joins
    # them deterministically instead of by keyword overlap. Falls back to cwe|endpoint
    # (from metadata) when unset. See venery/correlate.py.
    stable_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""
