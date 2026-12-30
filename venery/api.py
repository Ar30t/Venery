from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from venery.models import Asset, Finding, FindingEvent  # noqa: TC001 - runtime response models
from venery.posture import Posture, compute_posture
from venery.store import store


router = APIRouter(prefix="/api", tags=["platform"])


class FindingCreate(BaseModel):
    title: str = Field(..., min_length=1)
    source: str = "manual"
    asset_id: str | None = None
    category: str = ""
    severity: str = "medium"
    status: str = "open"
    description: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class StatusUpdate(BaseModel):
    status: str = Field(..., min_length=1)


# ---- Assets ------------------------------------------------------------- #
@router.get("/assets")
async def list_assets() -> list[Asset]:
    return await asyncio.to_thread(store.list_assets)


@router.get("/assets/{asset_id}")
async def get_asset(asset_id: str) -> Asset:
    asset = await asyncio.to_thread(store.get_asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    return asset


@router.get("/assets/{asset_id}/findings")
async def asset_findings(asset_id: str) -> list[Finding]:
    return await asyncio.to_thread(store.list_findings, asset_id=asset_id)


@router.delete("/assets/{asset_id}")
async def delete_asset(asset_id: str) -> dict[str, bool]:
    ok = await asyncio.to_thread(store.delete_asset, asset_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Asset not found")
    return {"deleted": True}


# ---- Findings ----------------------------------------------------------- #
@router.get("/findings")
async def list_findings(
    source: str | None = Query(default=None),
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    asset_id: str | None = Query(default=None),
) -> list[Finding]:
    return await asyncio.to_thread(
        store.list_findings,
        asset_id=asset_id,
        source=source,
        status=status,
        severity=severity,
    )


@router.get("/findings/summary")
async def findings_summary() -> dict[str, dict[str, int]]:
    """Counts by source / status / severity — a base for a posture score."""
    findings = await asyncio.to_thread(store.list_findings)
    summary: dict[str, dict[str, int]] = {"source": {}, "status": {}, "severity": {}}
    for f in findings:
        for dim, val in (("source", f.source), ("status", f.status), ("severity", f.severity)):
            summary[dim][val] = summary[dim].get(val, 0) + 1
    summary["total"] = {"count": len(findings)}
    return summary


@router.get("/posture")
async def posture() -> Posture:
    """Single 0-100 security posture score across all findings."""
    findings = await asyncio.to_thread(store.list_findings)
    return compute_posture(findings)


@router.get("/findings/{finding_id}")
async def get_finding(finding_id: str) -> Finding:
    finding = await asyncio.to_thread(store.get_finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


@router.get("/findings/{finding_id}/history")
async def finding_history(finding_id: str) -> list[FindingEvent]:
    """When scans saw or missed a finding, and every status change. Oldest first."""
    if await asyncio.to_thread(store.get_finding, finding_id) is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return await asyncio.to_thread(store.list_finding_events, finding_id)


@router.post("/findings")
async def create_finding(body: FindingCreate) -> Finding:
    return await asyncio.to_thread(
        store.add_finding,
        body.title,
        source=body.source,
        asset_id=body.asset_id,
        category=body.category,
        severity=body.severity,
        status=body.status,
        description=body.description,
        metadata=body.metadata,
    )


@router.patch("/findings/{finding_id}")
async def update_finding(finding_id: str, body: StatusUpdate) -> Finding:
    finding = await asyncio.to_thread(store.set_finding_status, finding_id, body.status)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


# ---- Maintenance -------------------------------------------------------- #
@router.delete("/store")
async def clear_store() -> dict[str, int]:
    """Wipe all findings and assets — a full reset of the shared report store."""
    return await asyncio.to_thread(store.clear_all)
