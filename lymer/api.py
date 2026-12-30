from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Literal

from fastapi import APIRouter, File, Form, HTTPException, Query, Response, UploadFile
from pydantic import BaseModel

from lymer import (
    SourceError,
    ThreatModelError,
    ThreatModelResult,
    defectdojo,
    extract_pdf_text,
    fetch_confluence_page,
    fetch_github_code_context,
    fetch_github_file,
    model_threats,
    reconcile,
)
from lymer.diff import diff_models
from lymer.export import to_csv, to_sarif
from lymer.jobs import JobRunner, ThreatModelJob, job_manager
from lymer.redaction import redact_secrets
from penthound.llm.config import LLMConfig
from venery.store import store


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/threatmodel", tags=["threatmodel"])

MAX_PDF_BYTES = 15 * 1024 * 1024

# Module-level singletons (FastAPI dependency markers) — avoids calls in defaults.
_PDF_FILE = File(...)
_NAME_FORM = Form(default=None)


class ThreatModelRequest(BaseModel):
    """Text or remote-source threat-model request.

    mode:
      - ``text``: use ``description`` verbatim.
      - ``github_repo``: fetch and analyze a repository's code (``url``, optional ``ref``).
      - ``github_file``: fetch a single PRD file from GitHub (``url``).
      - ``confluence``: fetch a PRD from a Confluence page (``url``).
    """

    mode: Literal["text", "github_repo", "github_file", "confluence"] = "text"
    description: str | None = None
    url: str | None = None
    ref: str | None = None
    name: str | None = None


def _persist_sync(result: ThreatModelResult, kind: str, identifier: str) -> str:
    asset = store.upsert_asset(
        kind,
        identifier or result.name or "system",
        name=result.name,
        metadata={"summary": result.summary, "module": "lymer"},
    )
    # Carry human/automated status forward across re-models, keyed by stable_id, so
    # a re-run doesn't wipe confirmed/refuted/mitigated/fixed verdicts. Surviving
    # threats keep their status; triaged threats that vanish are retired (not deleted)
    # below rather than silently dropped.
    prior = {
        f.metadata["stable_id"]: f
        for f in store.list_findings(asset_id=asset.id, source="lymer")
        if f.metadata.get("stable_id")
    }
    store.delete_findings(asset_id=asset.id, source="lymer")
    new_ids = {t.stable_id for t in result.threats}
    new_findings: list[dict[str, Any]] = []
    for t in result.threats:
        prev = prior.get(t.stable_id)
        if prev is None:
            status = "predicted"
        elif prev.status == "retired-pending-review":
            # The model re-emitted a previously-retired threat: restore its
            # pre-retirement verdict instead of leaving it retired.
            status = prev.metadata.get("retired_from_status") or "predicted"
        else:
            status = prev.status
        meta: dict[str, Any] = {
            "stable_id": t.stable_id,
            "component": t.component,
            "attack_scenario": t.attack_scenario,
            "mitigations": t.mitigations,
            "penthound_testable": t.penthound_testable,
            "likelihood": t.likelihood,
            "impact": t.impact,
            "llm_severity": t.llm_severity,
            "cwe": t.cwe,
            "capec": t.capec,
            "attack": t.attack,
            "owasp": t.owasp,
        }
        # Reconciliation verifier provenance (Phase 6): record when this threat was
        # remapped onto a prior id (reworded duplicate) or flagged as not a real/distinct
        # threat, so reviewers can see why identity carried over / why it's questioned.
        if t.merged_from:
            meta["merged_from"] = t.merged_from
        if t.disputed:
            meta["disputed"] = True
            meta["dispute_reason"] = t.dispute_reason
        # A surviving threat re-rated to a new severity keeps its verdict but is
        # flagged for re-review — so a 'confirmed'/'fixed' that was silently re-rated
        # from low to critical doesn't read as handled.
        if prev and status != "predicted" and prev.severity != t.severity:
            meta["needs_review"] = True
            meta["prior_severity"] = prev.severity
        new_findings.append(
            {
                "title": t.title,
                "source": "lymer",
                "asset_id": asset.id,
                "category": t.stride,
                "severity": t.severity,
                "status": status,
                "description": t.description,
                "metadata": meta,
            }
        )
    # Non-destructive retirement: a threat that carried a human/automated verdict but
    # vanished from this run is NOT silently deleted — it is kept as
    # "retired-pending-review" (preserving its pre-retirement verdict in metadata) so a
    # reviewer confirms retirement before the verdict is lost. This matters because the
    # generator is non-deterministic: a run that simply fails to re-emit a threat must
    # not destroy its triage history. Never-triaged ("predicted") threats that vanish
    # still drop out of the register.
    for sid, prev in prior.items():
        if sid in new_ids or prev.status == "predicted":
            continue
        retired_from = (
            prev.metadata.get("retired_from_status")
            if prev.status == "retired-pending-review"
            else prev.status
        )
        new_findings.append(
            {
                "title": prev.title,
                "source": "lymer",
                "asset_id": asset.id,
                "category": prev.category,
                "severity": prev.severity,
                "status": "retired-pending-review",
                "description": prev.description,
                "metadata": {
                    **prev.metadata,
                    "retired_pending_review": True,
                    "retired_from_status": retired_from,
                },
            }
        )
    # One bulk insert (single transaction) instead of a connection+commit per threat.
    store.add_findings(new_findings)
    # Append a versioned snapshot of the full model for history + re-model diff.
    store.add_threat_model(asset.id, result.model_dump_json())
    return asset.id


def _load_prior_findings(kind: str, identifier: str) -> dict[str, Any]:
    """Prior Lymer findings for an asset, keyed by stable_id — READ-ONLY (never
    creates the asset). Uses the same (kind, identifier) natural key _persist_sync upserts."""
    asset = store.find_asset(kind, identifier)
    if asset is None:
        return {}
    return {
        f.metadata["stable_id"]: f
        for f in store.list_findings(asset_id=asset.id, source="lymer")
        if f.metadata.get("stable_id")
    }


async def _reconcile_against_prior(
    result: ThreatModelResult, kind: str, identifier: str, source_text: str
) -> None:
    """Flag-gated: semantically reconcile the fresh model against the prior register so
    reworded duplicates keep their identity + triage (no diff churn) and disputed threats
    are flagged/dropped. Best-effort — any failure leaves the model exactly as generated."""
    ident = identifier or result.name or "system"
    prior = await asyncio.to_thread(_load_prior_findings, kind, ident)
    if not prior:
        return  # first model for this asset — nothing to reconcile against
    try:
        cfg = LLMConfig()
    except ValueError:
        return
    await reconcile.reconcile_identities(result, prior, source_text, cfg)


async def _persist(
    result: ThreatModelResult, kind: str, identifier: str, source_text: str = ""
) -> None:
    """Persist a model to the shared store; never fail the request on error."""
    # Reconcile is best-effort and must NEVER block a save: on any failure, persist the
    # model exactly as generated (the deterministic stable_id path still applies).
    if source_text and reconcile.reconcile_enabled():
        try:
            await _reconcile_against_prior(result, kind, identifier, source_text)
        except Exception:  # noqa: BLE001 - degrade to the un-reconciled model, still persist it
            logger.warning("Lymer reconcile failed; persisting as generated", exc_info=True)
    try:
        result.asset_id = await asyncio.to_thread(_persist_sync, result, kind, identifier)
    except Exception:  # noqa: BLE001 - persistence is best-effort, never fail the request
        logger.warning("Lymer persistence failed", exc_info=True)

    # DefectDojo push (flag-gated, best-effort). Runs only after a successful persist so the
    # asset + versioned snapshot exist; the blocking HTTP client runs off the event loop and
    # a push failure must never fail the re-model.
    if result.asset_id and defectdojo.is_enabled():
        try:
            await asyncio.to_thread(defectdojo.push_threat_model, result, result.asset_id)
        except Exception:  # noqa: BLE001 - best-effort external push
            logger.warning("Lymer->DefectDojo push failed", exc_info=True)


async def _resolve_source(body: ThreatModelRequest) -> tuple[str, str]:
    """Return (source_text, source_kind) for a request, fetching as needed."""
    if body.mode == "text":
        return body.description or "", "description"

    url = (body.url or "").strip()
    if body.mode == "github_repo":
        return await asyncio.to_thread(fetch_github_code_context, url, body.ref), "code"
    if body.mode == "github_file":
        text, pdf_bytes = await asyncio.to_thread(fetch_github_file, url)
        if pdf_bytes is not None:
            text = await asyncio.to_thread(extract_pdf_text, pdf_bytes)
        return text, "prd"
    # confluence
    return await asyncio.to_thread(fetch_confluence_page, url), "prd"


@router.post("")
async def create_threat_model(body: ThreatModelRequest) -> ThreatModelResult:
    """Run STRIDE threat modeling from text or a remote source (Lymer)."""
    if body.mode == "text" and not (body.description or "").strip():
        raise HTTPException(status_code=400, detail="Provide a system description")
    if body.mode != "text" and not (body.url or "").strip():
        raise HTTPException(status_code=400, detail="Provide a URL for this source mode")

    try:
        text, kind = await _resolve_source(body)
        result = await model_threats(text, body.name, kind)
    except (SourceError, ThreatModelError) as e:
        raise HTTPException(status_code=400, detail=str(e)) from e

    asset_kind = "repo" if body.mode == "github_repo" else "system"
    identifier = (body.url or "").strip() if body.mode != "text" else result.name
    await _persist(result, asset_kind, identifier, source_text=text)
    return result


@router.post("/upload")
async def create_threat_model_from_pdf(
    file: UploadFile = _PDF_FILE,
    name: str | None = _NAME_FORM,
) -> ThreatModelResult:
    """Run STRIDE threat modeling from an uploaded PRD PDF."""
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    if len(data) > MAX_PDF_BYTES:
        raise HTTPException(status_code=400, detail="PDF exceeds the 15 MB limit")
    try:
        text = await asyncio.to_thread(extract_pdf_text, data)
        result = await model_threats(text, name, "prd")
    except (SourceError, ThreatModelError) as e:
        raise HTTPException(status_code=400, detail=str(e)) from e

    await _persist(result, "system", result.name, source_text=text)
    return result


# --------------------------------------------------------------------------- #
# Async jobs — POST returns a job id immediately; the work runs in the
# background and the client polls GET /jobs/{id}. See create_threat_model above
# for the synchronous equivalent (kept for back-compat; see the async-jobs plan).
# --------------------------------------------------------------------------- #
def _request_runner(body: ThreatModelRequest) -> JobRunner:
    """Build the background runner for a text/remote-source request."""

    async def run(job: ThreatModelJob) -> ThreatModelResult:
        job_manager.set_stage(job, "resolving_source")
        text, kind = await _resolve_source(body)
        job_manager.set_stage(job, "modeling")  # redaction happens inside model_threats
        result = await model_threats(text, body.name, kind)
        job_manager.set_stage(job, "persisting")
        asset_kind = "repo" if body.mode == "github_repo" else "system"
        identifier = (body.url or "").strip() if body.mode != "text" else result.name
        await _persist(result, asset_kind, identifier, source_text=text)
        return result

    return run


def _pdf_runner(data: bytes, name: str | None) -> JobRunner:
    """Build the background runner for an uploaded PRD PDF."""

    async def run(job: ThreatModelJob) -> ThreatModelResult:
        job_manager.set_stage(job, "modeling")
        text = await asyncio.to_thread(extract_pdf_text, data)
        result = await model_threats(text, name, "prd")
        job_manager.set_stage(job, "persisting")
        await _persist(result, "system", result.name, source_text=text)
        return result

    return run


@router.post("/jobs", status_code=202)
async def create_threat_model_job(body: ThreatModelRequest) -> dict[str, str]:
    """Queue a STRIDE threat model; returns a job id to poll. Source errors and
    model errors surface on the job (GET /jobs/{id}), not as HTTP errors here."""
    if body.mode == "text" and not (body.description or "").strip():
        raise HTTPException(status_code=400, detail="Provide a system description")
    if body.mode != "text" and not (body.url or "").strip():
        raise HTTPException(status_code=400, detail="Provide a URL for this source mode")

    # A URL can carry a secret (userinfo or ?token=…) and the label is echoed via
    # GET /jobs, so scrub it before storing.
    label, _ = redact_secrets(f"{body.mode}: {body.url or body.name or 'text'}")
    job = job_manager.submit(_request_runner(body), label=label)
    return {"job_id": job.job_id, "status": job.status}


@router.post("/jobs/upload", status_code=202)
async def create_threat_model_job_from_pdf(
    file: UploadFile = _PDF_FILE,
    name: str | None = _NAME_FORM,
) -> dict[str, str]:
    """Queue a STRIDE threat model from an uploaded PRD PDF; returns a job id."""
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    if len(data) > MAX_PDF_BYTES:
        raise HTTPException(status_code=400, detail="PDF exceeds the 15 MB limit")
    job = job_manager.submit(_pdf_runner(data, name), label=f"upload: {name or 'PRD'}")
    return {"job_id": job.job_id, "status": job.status}


@router.get("/jobs")
async def list_threat_model_jobs() -> list[dict[str, Any]]:
    """List threat-model jobs (most recent first). Result payloads are omitted here
    to keep the list light — fetch GET /jobs/{id} for a finished job's full model."""
    return [job.to_status(include_result=False) for job in job_manager.list()]


@router.get("/jobs/{job_id}")
async def get_threat_model_job(job_id: str) -> dict[str, Any]:
    """Job status; includes the full result once status is ``done``."""
    job = job_manager.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Threat-model job not found")
    return job.to_status()


# --------------------------------------------------------------------------- #
# Persisted models — durable, so the UI can browse and reopen past work
# independent of the in-memory job records (which don't survive a restart).
# --------------------------------------------------------------------------- #
@router.get("/models")
async def list_persisted_threat_models() -> list[dict[str, Any]]:
    """Threat models durably persisted to the store (most recently modeled first).
    Unlike GET /jobs, these survive process restarts and the job-retention cap."""
    rows = await asyncio.to_thread(store.list_threat_model_assets)
    # The stored identifier is the raw source (a URL that can carry userinfo or a
    # ?token=… secret), and it's echoed to the browser here + used as the panel
    # title when no name was given. Scrub it, mirroring the job-label redaction.
    for r in rows:
        r["identifier"], _ = redact_secrets(str(r.get("identifier") or ""))
        r["name"], _ = redact_secrets(str(r.get("name") or ""))
    return rows


# --------------------------------------------------------------------------- #
# Lifecycle (Phase 4): versioned history + re-model diff for a persisted asset.
# --------------------------------------------------------------------------- #
@router.get("/asset/{asset_id}")
async def get_persisted_threat_model(
    asset_id: str, version: int | None = Query(default=None)
) -> ThreatModelResult:
    """The latest (or a specific version of the) persisted threat model for an
    asset, for reopening it in the UI. The stored snapshot is serialized before its
    own ``asset_id`` is assigned (persistence sets it after the write), so inject it
    here — the diff/export actions key off it."""
    snap = await asyncio.to_thread(store.get_threat_model, asset_id, version)
    if not snap:
        raise HTTPException(status_code=404, detail="No persisted threat model for this asset")
    result = ThreatModelResult.model_validate(snap["model"])
    result.asset_id = asset_id
    return result


@router.get("/asset/{asset_id}/versions")
async def threat_model_versions(asset_id: str) -> list[dict[str, Any]]:
    """Version metadata (newest first) for an asset's threat-model history."""
    return await asyncio.to_thread(store.list_threat_model_versions, asset_id)


@router.get("/asset/{asset_id}/diff")
async def threat_model_diff(asset_id: str) -> dict[str, Any]:
    """Diff the two most recent versions of an asset's threat model.

    Returns ``{"available": false}`` when there is no prior version to compare."""
    versions = await asyncio.to_thread(store.list_threat_model_versions, asset_id)
    if len(versions) < 2:
        return {"available": False}
    new_v, old_v = versions[0]["version"], versions[1]["version"]
    new_snap = await asyncio.to_thread(store.get_threat_model, asset_id, new_v)
    old_snap = await asyncio.to_thread(store.get_threat_model, asset_id, old_v)
    if not new_snap or not old_snap:
        return {"available": False}
    delta = diff_models(
        ThreatModelResult.model_validate(old_snap["model"]),
        ThreatModelResult.model_validate(new_snap["model"]),
    )
    return {
        "available": True,
        "from_version": old_v,
        "to_version": new_v,
        "diff": delta.model_dump(),
    }


@router.get("/asset/{asset_id}/export")
async def export_threat_model(asset_id: str, fmt: str = Query("sarif", alias="format")) -> Response:
    """Export an asset's latest threat model as SARIF (GitHub code scanning) or CSV."""
    snap = await asyncio.to_thread(store.get_threat_model, asset_id)
    if not snap:
        raise HTTPException(status_code=404, detail="No persisted threat model for this asset")
    result = ThreatModelResult.model_validate(snap["model"])
    # ASCII-only: a non-ASCII name (isalnum() is true for Unicode letters) would
    # break the latin-1-encoded Content-Disposition header and 500 the request.
    slug = (
        "".join(c if (c.isascii() and c.isalnum()) else "-" for c in result.name.lower()).strip("-")
        or "model"
    )
    if fmt == "csv":
        return Response(
            content=to_csv(result),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{slug}-threats.csv"'},
        )
    if fmt == "sarif":
        return Response(
            content=json.dumps(to_sarif(result), indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{slug}.sarif"'},
        )
    raise HTTPException(status_code=400, detail="format must be 'sarif' or 'csv'")


# --------------------------------------------------------------------------- #
# DefectDojo integration (P3): status + manual push (backfill/retry/force)
# --------------------------------------------------------------------------- #
@router.get("/defectdojo/status")
async def defectdojo_status() -> dict[str, Any]:
    """Whether the Lymer->DefectDojo push is enabled + the shared Dojo instance is
    configured, plus which reconciliation back-channels are on."""
    return {
        "enabled": defectdojo.is_enabled(),
        "configured": defectdojo.is_configured(),
        "sync_severity": defectdojo.sync_severity_enabled(),
        "verified_on_confirm": defectdojo.verified_on_confirm_enabled(),
    }


@router.get("/asset/{asset_id}/defectdojo")
async def asset_defectdojo_link(asset_id: str) -> dict[str, Any]:
    """The cached DefectDojo link (product/engagement/test ids + last-push state) for an asset."""
    link = await asyncio.to_thread(store.get_dojo_link, asset_id)
    return {"linked": link is not None, "link": link}


@router.post("/asset/{asset_id}/push-defectdojo")
async def push_asset_to_defectdojo(
    asset_id: str, force: bool = Query(default=False)
) -> dict[str, Any]:
    """Manually push an asset's latest persisted model to DefectDojo (backfill / retry).
    ``force=true`` bypasses the version + mass-closure guards (use to push past a large,
    intentional shrink)."""
    if not defectdojo.is_enabled():
        raise HTTPException(status_code=400, detail="DefectDojo push is disabled for Lymer")
    if not defectdojo.is_configured():
        raise HTTPException(status_code=400, detail="DefectDojo URL / API key are not configured")
    snap = await asyncio.to_thread(store.get_threat_model, asset_id)
    if not snap:
        raise HTTPException(status_code=404, detail="No persisted threat model for this asset")
    result = ThreatModelResult.model_validate(snap["model"])
    result.asset_id = asset_id
    await asyncio.to_thread(defectdojo.push_threat_model, result, asset_id, force=force)
    link = await asyncio.to_thread(store.get_dojo_link, asset_id)
    pushed_v = int((link or {}).get("last_pushed_version") or 0)
    pushed = bool(link and pushed_v >= int(snap.get("version") or 0))
    return {"status": "ok", "pushed": pushed, "version": snap.get("version"), "link": link}
