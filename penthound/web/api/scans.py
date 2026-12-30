from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect

from lymer import defectdojo
from penthound.web.auth import enforce, resolve_ws_principal
from penthound.web.schemas import (
    AgentMessageRequest,
    DiffPreviewRequest,
    ScanCreateRequest,
    ScanRerunRequest,
)
from penthound.web.services.events import event_bus
from penthound.web.services.run_loader import is_scan_active
from penthound.web.services.scan_manager import (
    ScanActiveError,
    ScanNotRerunnableError,
    scan_manager,
)
from venery.correlate import correlate
from venery.matching import is_repeat
from venery.store import store


router = APIRouter(prefix="/api/scans", tags=["scans"])

# Per-route RBAC (the capability per path lives in auth/enforcement.py). Applied
# per-route rather than router-wide so the WebSocket /stream is left to auth via a
# stream ticket in-handler instead of a header the browser can't send.
_guard = [Depends(enforce)]

logger = logging.getLogger(__name__)

_SEVERITIES = {"critical", "high", "medium", "low", "info"}

# Cap the per-connection history replay so joining a long-running scan doesn't
# ship an unbounded backlog before the live tail starts.
_BACKFILL_LIMIT = 800

# Application-level keepalive interval for the live-stream WebSocket. A scan can
# go quiet for minutes during long tool execution; if no frame crosses the wire,
# an ingress / load-balancer idle timeout (Traefik, AWS ALB 60s, etc.) reaps the
# connection and the live feed stalls. Kept well under common 60s idle timeouts.
_HEARTBEAT_S = 20.0


def _normalize_repo_identifier(url: str) -> str:
    """Canonical asset key for a repository target: strip a trailing ``.git`` and
    slashes so one repo maps to ONE asset regardless of how the target was given —
    ``https://host/org/repo`` (the UI and Lymer convention) or ``…/repo.git``
    (the CI workflow appends ``.git`` to force repository classification for private
    repos). Without this, a workflow-triggered scan and its Lymer threat model
    would key two different assets and their findings would never correlate."""
    cleaned = (url or "").strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4].rstrip("/")
    return cleaned


def _scan_asset(detail: dict[str, Any]) -> tuple[str, str, str] | None:
    """Derive (asset_kind, identifier, name) from a scan's first target."""
    targets = (detail.get("scan_config") or {}).get("targets") or []
    if not targets:
        return None
    first = targets[0]
    details = first.get("details", {}) or {}
    original = first.get("original", "") or ""
    if first.get("type") == "repository":
        ident = _normalize_repo_identifier(details.get("target_repo") or original)
        return ("repo", ident, detail.get("run_name", ident))
    ident = details.get("target_url") or original
    return ("url", ident, detail.get("run_name", ident))


def _scan_started_at(detail: dict[str, Any]) -> str:
    """The scan's start as UTC ISO, comparable with the store's timestamps."""
    try:
        started = datetime.fromisoformat(str(detail.get("start_time")))
    except ValueError:
        return datetime.now(UTC).isoformat()
    if started.tzinfo is None:
        started = started.replace(tzinfo=UTC)
    return started.astimezone(UTC).isoformat()


def _to_store_finding(f: dict[str, Any], seed_ids: list[str]) -> dict[str, Any]:
    sev = str(f.get("severity") or "medium").lower()
    code_locations = f.get("code_locations") or [{}]
    metadata: dict[str, Any] = {
        "endpoint": f.get("endpoint"),
        "method": f.get("method"),
        "cve": f.get("cve"),
        "cwe": f.get("cwe"),
    }
    # Source findings often have no endpoint; the file then says where they are.
    if code_locations[0].get("file"):
        metadata["location"] = code_locations[0]["file"]
    # Match the "[#<id>]" tag the instructions ask the agent to cite — not a bare
    # substring — so one seed id can't false-match as a substring of another and an
    # incidental hex blob can't false-stamp. If a finding cites several, the first (in
    # seed order) wins; the rest fall through to correlate's keyword tier.
    haystack = f"{f.get('title') or ''} {f.get('description') or ''}"
    echoed = next((sid for sid in seed_ids if sid and f"[#{sid}]" in haystack), None)
    if echoed:
        metadata["stable_id"] = echoed
    return {
        "title": str(f.get("title") or "Finding"),
        "category": str(f.get("cwe") or "vulnerability"),
        "severity": sev if sev in _SEVERITIES else "medium",
        "description": str(f.get("description") or ""),
        "metadata": metadata,
    }


def _retest_verdicts(scan_id: str, detail: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """A rerun's ``(verdict, parent finding)`` pairs; empty for an ordinary scan."""
    retest = scan_manager.get_prior_validations(scan_id)
    validations = retest["validations"]
    if not validations:
        return []
    parent_id = (detail.get("scan_config") or {}).get("parent_run_id")
    # The rerun keeps only a compact copy; prefer the parent's full report if it's there.
    full = {f.get("id"): f for f in scan_manager.get_findings(parent_id)} if parent_id else {}
    return [
        (str(validations[p["id"]].get("status")), full.get(p["id"], p))
        for p in retest["prior_findings"]
        if p.get("id") in validations
    ]


def _sync_scan_to_store(
    detail: dict[str, Any],
    findings: list[dict[str, Any]],
    retests: list[tuple[str, dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    asset_info = _scan_asset(detail)
    if asset_info is None:
        return {
            "synced": 0,
            "confirmed_threats": 0,
            "reopened": 0,
            "fixed": 0,
            "not_seen": 0,
            "asset_id": None,
        }
    kind, identifier, name = asset_info
    asset = store.upsert_asset(kind, identifier, name=name, metadata={"module": "penthound"})

    # Lymer seed (P4b): the predicted threats this scan was asked to validate. If a
    # confirmed finding ECHOES a seed's stable_id in its text, stamp that id so correlate()
    # joins it to the predicted threat deterministically (the id is STAMPED, never recomputed
    # — penthound's own hash basis differs). High-precision: only an echoed id counts as
    # evidence; unmatched findings fall back to correlate()'s keyword tier as before.
    seed_ids = [
        str(s["stable_id"])
        for s in ((detail.get("scan_config") or {}).get("seed_threats") or [])
        if isinstance(s, dict) and s.get("stable_id")
    ]

    reported = [_to_store_finding(f, seed_ids) for f in findings]
    fixed = []
    for verdict, prior in retests or []:
        rechecked = _to_store_finding(prior, seed_ids)
        if verdict == "fixed":
            fixed.append(rechecked)
        elif verdict in ("confirmed", "partial") and not any(
            is_repeat(rechecked, r) for r in reported
        ):
            reported.append({**rechecked, "retested": True})

    scan_config = detail.get("scan_config") or {}
    outcome = store.record_scan(
        asset_id=asset.id,
        source="penthound",
        scan_id=str(detail.get("id") or detail.get("run_name")),
        scan_at=_scan_started_at(detail),
        reported=reported,
        fixed=fixed,
        # A stopped scan or a diff-only one says nothing about findings it didn't report.
        complete=detail.get("status") == "completed"
        and not (scan_config.get("diff_scope") or {}).get("active"),
    )

    # Close the loop: confirm predicted threats that match a real finding.
    predicted = store.list_findings(asset_id=asset.id, source="lymer", status="predicted")
    confirmed_ids = correlate(predicted, outcome.confirmed)
    for fid in confirmed_ids:
        store.set_finding_status(fid, "confirmed")

    # Penthound validated these predicted threats -> mark the matching DefectDojo findings
    # verified=true (best-effort, flag-gated; never flips active). See lymer.defectdojo.
    if confirmed_ids and defectdojo.verified_on_confirm_enabled() and defectdojo.is_enabled():
        by_id = {f.id: f for f in predicted}
        dd_test = (store.get_dojo_link(asset.id) or {}).get("test_id")
        for fid in confirmed_ids:
            finding = by_id.get(fid)
            sid = finding.metadata.get("stable_id") if finding else None
            if not sid:
                continue
            try:
                defectdojo.mark_verified(kind, identifier, str(sid), test_id=dd_test)
            except Exception:  # noqa: BLE001 - best-effort external side-channel
                logger.warning("Lymer->DefectDojo verified-flip failed for %s", sid)

    return {
        "asset_id": asset.id,
        "synced": len(findings),
        "confirmed_threats": len(confirmed_ids),
        "reopened": outcome.reopened,
        "fixed": outcome.fixed,
        "not_seen": outcome.not_seen,
    }


@router.get("", dependencies=_guard)
async def list_scans() -> list[dict[str, Any]]:
    return scan_manager.list_scans()


@router.post("/preview-diff", dependencies=_guard)
async def preview_diff(body: DiffPreviewRequest) -> dict[str, Any]:
    try:
        return scan_manager.preview_diff_scope(
            body.repo_url,
            branch=body.branch,
            diff_base=body.diff_base,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from e


@router.post("", dependencies=_guard)
async def create_scan(body: ScanCreateRequest) -> dict[str, Any]:
    try:
        await scan_manager.warm_up_llm()
        record = scan_manager.start_scan(body)
        return {
            "id": record.scan_id,
            "run_name": record.run_name,
            "status": record.status,
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from e


@router.get("/{scan_id}", dependencies=_guard)
async def get_scan(scan_id: str) -> dict[str, Any]:
    detail = scan_manager.get_scan(scan_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Scan not found")
    return detail


@router.get("/{scan_id}/findings", dependencies=_guard)
async def get_findings(scan_id: str) -> list[dict[str, Any]]:
    return scan_manager.get_findings(scan_id)


@router.get("/{scan_id}/attack-graph", dependencies=_guard)
async def get_attack_graph(scan_id: str) -> dict[str, Any]:
    if scan_manager.get_scan(scan_id) is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan_manager.get_attack_graph(scan_id)


@router.get("/{scan_id}/proofs/{report_id}", dependencies=_guard)
async def get_proof_certificate(scan_id: str, report_id: str) -> dict[str, Any]:
    certificate = scan_manager.get_proof_certificate(scan_id, report_id)
    if certificate is None:
        raise HTTPException(status_code=404, detail="Proof certificate not found")
    return certificate


@router.post("/{scan_id}/sync-findings", dependencies=_guard)
async def sync_scan_findings(scan_id: str) -> dict[str, Any]:
    """Merge this scan's findings into the shared store (source=penthound), keeping
    earlier findings and their history, and confirm any matching predicted Lymer threats
    on the same asset."""
    detail = scan_manager.get_scan(scan_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Scan not found")
    findings = scan_manager.get_findings(scan_id)
    retests = _retest_verdicts(scan_id, detail)
    return await asyncio.to_thread(_sync_scan_to_store, detail, findings, retests)


@router.get("/{scan_id}/events", dependencies=_guard)
async def get_events(scan_id: str) -> dict[str, Any]:
    events = scan_manager.get_events(scan_id)
    return {"events": events}


@router.get("/{scan_id}/prior-validations", dependencies=_guard)
async def get_prior_validations(scan_id: str) -> dict[str, Any]:
    detail = scan_manager.get_scan(scan_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan_manager.get_prior_validations(scan_id)


@router.post("/{scan_id}/rerun", status_code=201, dependencies=_guard)
async def rerun_scan(scan_id: str, body: ScanRerunRequest) -> dict[str, Any]:
    try:
        await scan_manager.warm_up_llm()
        record = scan_manager.start_rerun(scan_id, body)
        return {
            "id": record.scan_id,
            "run_name": record.run_name,
            "status": record.status,
            "parent_scan_id": scan_id,
        }
    except ScanNotRerunnableError as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from e


@router.get("/{scan_id}/agents", dependencies=_guard)
async def get_agents(scan_id: str) -> dict[str, Any]:
    return scan_manager.get_agents(scan_id)


@router.post("/{scan_id}/agents/{agent_id}/messages", dependencies=_guard)
async def post_agent_message(
    scan_id: str, agent_id: str, body: AgentMessageRequest
) -> dict[str, Any]:
    result = scan_manager.send_message(scan_id, agent_id, body.message)
    if not result.get("success", True):
        raise HTTPException(status_code=400, detail=result.get("message", "Failed to send"))
    return result


@router.post("/{scan_id}/agents/{agent_id}/stop", dependencies=_guard)
async def stop_agent(scan_id: str, agent_id: str) -> dict[str, Any]:
    result = scan_manager.stop_agent(scan_id, agent_id)
    if not result.get("success"):
        raise HTTPException(
            status_code=400,
            detail=result.get("error") or result.get("message", "Failed to stop agent"),
        )
    return result


@router.post("/{scan_id}/stop", dependencies=_guard)
async def stop_scan(scan_id: str) -> dict[str, Any]:
    if not scan_manager.stop_scan(scan_id):
        raise HTTPException(status_code=404, detail="Scan not found or not active")
    return {"success": True, "scan_id": scan_id}


@router.delete("/{scan_id}", dependencies=_guard)
async def delete_scan(scan_id: str) -> dict[str, Any]:
    try:
        if not scan_manager.delete_scan(scan_id):
            raise HTTPException(status_code=404, detail="Scan not found")
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except ScanActiveError as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    except OSError as e:
        raise HTTPException(status_code=500, detail=str(e)) from e
    return {"success": True, "scan_id": scan_id}


async def _replay_history(websocket: WebSocket, scan_id: str) -> None:
    """Send every persisted event for a terminal scan, then close the socket."""
    for event in scan_manager.get_events(scan_id):
        await websocket.send_text(json.dumps(event, default=str))
    await websocket.send_text(json.dumps({"type": "scan.history.complete", "scan_id": scan_id}))
    await websocket.close()


@router.websocket("/{scan_id}/stream")
async def scan_stream(websocket: WebSocket, scan_id: str) -> None:
    # A browser can't set an auth header on a WS handshake, so authenticate via a
    # short-lived stream ticket (?ticket=). resolve_ws_principal returns the local
    # admin when auth is disabled, so this is a no-op until auth is configured.
    principal = resolve_ws_principal(websocket.query_params.get("ticket"))
    if principal is None or not principal.has("penthound:read"):
        await websocket.close(code=1008)  # policy violation
        return

    await websocket.accept()
    detail = scan_manager.get_scan(scan_id)
    if detail:
        await websocket.send_text(json.dumps({"type": "scan.snapshot", "payload": detail}))

    status = str((detail or {}).get("status", "unknown"))
    if not is_scan_active(status):
        await _replay_history(websocket, scan_id)
        return

    # Subscribe BEFORE re-reading the status. If the scan finishes between the
    # get_scan() above and here, its terminal event would be published to no
    # subscriber and the client would block forever on queue.get(). Subscribing
    # first and then re-checking means we either catch the terminal event live or
    # detect the already-terminal status and replay history instead.
    queue = await event_bus.subscribe(scan_id)
    try:
        detail = scan_manager.get_scan(scan_id)
        if not is_scan_active(str((detail or {}).get("status", "unknown"))):
            await _replay_history(websocket, scan_id)
            return
        # Backfill prior activity so a viewer joining mid-scan sees the full log,
        # not just events from now on. We subscribed first, so the small overlap
        # between this replay and the live tail is deduped client-side by event
        # identity. The marker tells the client history is done (so it can resume
        # live-only handling of new findings/deltas).
        history = scan_manager.get_persisted_events(scan_id)
        for event in history[-_BACKFILL_LIMIT:]:
            await websocket.send_text(json.dumps(event, default=str))
        await websocket.send_text(
            json.dumps({"type": "scan.backfill.complete", "scan_id": scan_id})
        )
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=_HEARTBEAT_S)
            except TimeoutError:
                # No scan activity for _HEARTBEAT_S — send a real data frame so
                # idle-timeout proxies/load balancers keep the connection open.
                await websocket.send_text(json.dumps({"type": "scan.heartbeat"}))
                continue
            await websocket.send_text(json.dumps(event, default=str))
    except WebSocketDisconnect:
        pass
    finally:
        await event_bus.unsubscribe(scan_id, queue)
