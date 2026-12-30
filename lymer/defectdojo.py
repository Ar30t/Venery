"""Lymer -> DefectDojo push (P0/P1 of docs/lymer-defectdojo-plan.md).

Pushes the living threat register to DefectDojo as a Generic Findings Import
(``"type": "Lymer"``), reimported once per model version so DefectDojo computes
created / untouched / closed / reactivated declaratively. Identity is carried entirely by
each threat's ``stable_id`` (which the reconcile verifier keeps stable across rewordings),
so a re-model never duplicates or churns findings that are really the same.

Topology (per the settled design): ONE fixed Product, ONE Engagement per asset, ONE
long-lived Test per asset. Identity is namespaced by ``asset_key`` in every
``unique_id_from_tool``, so a shared Product is safe (threats from different assets can
never collide or merge).

Reuses the low-level HTTP + field-mapping layer of the existing Penthound integration
(``penthound/integrations/defectdojo/``); adds only the Lymer-specific mapping, the
reimport call, and the per-asset bookkeeping. Flag-gated OFF; best-effort (never fails a
re-model); all network I/O is synchronous and meant to run via ``asyncio.to_thread``.
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import requests

from penthound.config import Config
from penthound.integrations.defectdojo.client import DefectDojoError, _fetch_all_pages, _request
from penthound.integrations.defectdojo.mapper import (
    apply_defectdojo_field_limits,
    normalize_cwe,
    normalize_severity,
)
from venery.store import store


if TYPE_CHECKING:
    from lymer.schemas import Threat, ThreatModelResult


logger = logging.getLogger(__name__)

_SCAN_TYPE = "Generic Findings Import"
_UID_SCHEME = "v1"  # bump if engine._stable_id derivation changes (ship a migration, not churn)
_TRUE = {"1", "true", "yes", "on"}


# --------------------------------------------------------------------------- #
# Flags / config
# --------------------------------------------------------------------------- #
def _cfg(name: str, default: str = "") -> str:
    return (Config.get(name) or default).strip()


def is_enabled() -> bool:
    return _cfg("lymer_defectdojo_enabled", "0").lower() in _TRUE


def is_configured() -> bool:
    """The shared Dojo instance URL + token are set (reused from the penthound_defectdojo block)."""
    return bool(_cfg("penthound_defectdojo_url") and _cfg("penthound_defectdojo_api_key"))


def sync_severity_enabled() -> bool:
    return _cfg("lymer_defectdojo_sync_severity", "1").lower() in _TRUE


def verified_on_confirm_enabled() -> bool:
    return _cfg("lymer_defectdojo_verified_on_confirm", "1").lower() in _TRUE


# --------------------------------------------------------------------------- #
# Identity
# --------------------------------------------------------------------------- #
def asset_key(kind: str, identifier: str) -> str:
    """Stable, opaque per-asset key. Hashed (not raw identifier) so it is unambiguous to
    parse and survives a store rebuild; short prefix keeps UIDs within Dojo's varchar limit."""
    return hashlib.sha256(f"{kind}|{identifier}".encode()).hexdigest()[:12]


def unique_id(akey: str, stable_id: str) -> str:
    """The DefectDojo dedup/reimport key. Namespaced by scheme version + asset so it is
    globally unique and never merges across assets or tools."""
    return f"lymer:{_UID_SCHEME}:{akey}:{stable_id}"


# --------------------------------------------------------------------------- #
# Mapping: Threat -> Generic Findings Import entry
# --------------------------------------------------------------------------- #
def _stride_tag(stride: str) -> str:
    return "stride:" + stride.strip().lower().replace(" ", "_")


def _references(threat: Threat, akey: str) -> str:
    lines: list[str] = []
    for c in threat.cwe:
        num = c.rsplit("-", 1)[-1]
        lines.append(f"CWE-{num}: https://cwe.mitre.org/data/definitions/{num}.html")
    for c in threat.capec:
        num = c.rsplit("-", 1)[-1]
        lines.append(f"CAPEC-{num}: https://capec.mitre.org/data/definitions/{num}.html")
    lines.extend(
        f"ATT&CK {a}: https://attack.mitre.org/techniques/{a.replace('.', '/')}/"
        for a in threat.attack
    )
    lines.extend(f"OWASP {o}" for o in threat.owasp)
    ui_base = _cfg("lymer_defectdojo_ui_base")
    if ui_base:
        lines.append(f"Venery: {ui_base.rstrip('/')}/lymer?asset={akey}")
    return "\n".join(lines)


def _description(threat: Threat, uid: str) -> str:
    # First line embeds uid + component: in degraded mode (dedup env vars not deployed) this
    # puts the identity inside the hashed text, so distinct threats still never merge.
    parts = [f"Threat {uid} on component: {threat.component or 'system'}", "", threat.description]
    if threat.merged_from:
        parts.append(f"\n(reconciled from prior id {threat.merged_from} — reworded, same threat)")
    if threat.disputed:
        reason = threat.dispute_reason or "not a distinct/real threat"
        parts.append(f"\n[verifier-disputed: {reason}]")
    locators = [e.locator for e in threat.evidence if e.locator]
    if locators:
        parts.append("\nEvidence: " + "; ".join(locators))
    justification = (
        f"\nSeverity: likelihood={threat.likelihood} x impact={threat.impact} => {threat.severity}"
    )
    if threat.llm_severity:
        justification += f" (model advisory: {threat.llm_severity})"
    if threat.rationale:
        justification += f". {threat.rationale}"
    parts.append(justification)
    return "\n".join(parts)


def threat_to_finding(threat: Threat, akey: str, scan_date: str) -> dict[str, Any]:
    """Map one Threat to a Generic Findings Import entry. ``stable_id`` is the sole identity
    (via ``unique_id_from_tool``); ``component_name`` is display-only, never identity."""
    uid = unique_id(akey, threat.stable_id)
    tags = ["lymer", _stride_tag(threat.stride)]
    if threat.penthound_testable:
        tags.append("penthound-testable")
    if threat.disputed:
        tags.append("disputed")
    finding: dict[str, Any] = {
        "title": threat.title,
        "severity": normalize_severity(threat.severity),
        "description": _description(threat, uid),
        "mitigation": "\n".join(f"- {m}" for m in threat.mitigations),
        "impact": threat.rationale or "",
        "steps_to_reproduce": threat.attack_scenario or "",
        "references": _references(threat, akey),
        "unique_id_from_tool": uid,
        "vuln_id_from_tool": threat.stable_id,
        "component_name": threat.component or "",
        "date": scan_date,
        "tags": tags,
        "static_finding": True,
        "dynamic_finding": False,
    }
    cwe = normalize_cwe(threat.cwe[0]) if threat.cwe else None
    if cwe is not None:
        finding["cwe"] = cwe
    return apply_defectdojo_field_limits(finding)


def build_payload(result: ThreatModelResult, akey: str, scan_date: str) -> dict[str, Any]:
    """The Generic Findings Import document. The top-level ``type`` routes it to the private
    test type ``Lymer Scan (Generic Findings Import)`` whose dedup is uid-only."""
    return {
        "type": "Lymer",
        "findings": [threat_to_finding(t, akey, scan_date) for t in result.threats],
    }


# --------------------------------------------------------------------------- #
# Scan upload: first push imports, later pushes reimport
# --------------------------------------------------------------------------- #
def _post_scan(path: str, payload: dict[str, Any], data: dict[str, str]) -> dict[str, Any]:
    """POST a Generic Findings Import document to import-scan / reimport-scan as multipart.

    The file part is passed as immutable ``bytes``, never a stream. ``_request`` is
    tenacity-retried, and a stream (e.g. ``io.BytesIO``) is read to EOF on the first
    attempt, so a retry would re-send an EMPTY body — which DefectDojo rejects with
    HTTP 400 "Expecting value: line 1 column 1 (char 0)". ``requests`` re-encodes bytes
    from scratch on every attempt, so a retry always sends the full document.
    """
    file_bytes = json.dumps(payload).encode("utf-8")
    files = {"file": ("lymer.json", file_bytes, "application/json")}
    response = _request("POST", path, files=files, data=data)
    try:
        body = response.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def import_scan(
    payload: dict[str, Any], *, akey: str, engagement_name: str, scan_date: str
) -> dict[str, Any]:
    """First push for an asset: auto-create the Engagement + Test under the fixed Product."""
    data = {
        "scan_type": _SCAN_TYPE,
        "auto_create_context": "true",
        "product_type_name": _cfg("lymer_defectdojo_product_type", "Threat Models"),
        "product_name": _cfg("lymer_defectdojo_product_name", "Threat Models"),
        "engagement_name": engagement_name,
        "test_title": _cfg("lymer_defectdojo_test_title", "Lymer"),
        "service": akey,
        "scan_date": scan_date,
        # First import must NOT close: there is nothing prior, and auto-created context is fresh.
        "close_old_findings": "false",
        "minimum_severity": _cfg("lymer_defectdojo_minimum_severity", "Info"),
    }
    return _post_scan("/api/v2/import-scan/", payload, data)


def reimport_scan(
    payload: dict[str, Any], *, test_id: int, akey: str, scan_date: str
) -> dict[str, Any]:
    """Every later push: declaratively reconcile the existing Test against the full register.
    ``service`` MUST equal the import's (closure is service-scoped)."""
    data = {
        "scan_type": _SCAN_TYPE,
        "test": str(test_id),
        "service": akey,
        "scan_date": scan_date,
        "close_old_findings": "true",
        "do_not_reactivate": "false",
        "minimum_severity": _cfg("lymer_defectdojo_minimum_severity", "Info"),
    }
    return _post_scan("/api/v2/reimport-scan/", payload, data)


def _test_id_from_response(resp: dict[str, Any]) -> int | None:
    for key in ("test", "test_id"):
        value = resp.get(key)
        if isinstance(value, int):
            return value
        if isinstance(value, str) and value.isdigit():
            return int(value)
    return None


def _is_404(exc: BaseException) -> bool:
    return (
        isinstance(exc, requests.HTTPError)
        and exc.response is not None
        and exc.response.status_code == 404
    )


# --------------------------------------------------------------------------- #
# Findings API (P2: analyst reconciliation back-channel)
# --------------------------------------------------------------------------- #
def find_finding_by_uid(uid: str, *, test_id: int | None = None) -> dict[str, Any] | None:
    """Look up a single finding by its unique_id_from_tool. Filters client-side on the exact
    uid too, so it is correct whether or not the server honours the ``unique_id_from_tool``
    query param (an unverified claim); passing ``test_id`` bounds the scan when it doesn't."""
    params: dict[str, Any] = {"unique_id_from_tool": uid}
    if test_id:
        params["test"] = test_id
    try:
        rows = _fetch_all_pages("/api/v2/findings/", params=params)
    except Exception:  # noqa: BLE001 - best-effort lookup
        return None
    for row in rows:
        if row.get("unique_id_from_tool") == uid:
            return row
    return None


def patch_finding(finding_id: int, body: dict[str, Any]) -> bool:
    try:
        _request("PATCH", f"/api/v2/findings/{finding_id}/", json_body=body)
    except Exception:  # noqa: BLE001 - best-effort
        logger.warning("Lymer->DefectDojo: PATCH finding %s failed", finding_id)
        return False
    return True


def reconcile_severities(
    result: ThreatModelResult,
    akey: str,
    prior_severities: dict[str, str],
    *,
    test_id: int | None = None,
) -> int:
    """Reimport leaves matched findings untouched, so a same-stable_id severity re-rate never
    reaches Dojo. Reconcile it here: PATCH the finding's severity ONLY when Dojo still shows
    the value WE last pushed (analyst untouched); if an analyst changed it, tag ``severity-drift``
    and leave the value alone. Reconciles the FULL register vs prior so a failed run self-heals.
    Returns the number of findings patched."""
    if not sync_severity_enabled():
        return 0
    patched = 0
    for threat in result.threats:
        prev = prior_severities.get(threat.stable_id)
        if prev is None:
            continue
        new_sev = normalize_severity(threat.severity)
        prev_sev = normalize_severity(prev)
        if new_sev == prev_sev:
            continue
        finding = find_finding_by_uid(unique_id(akey, threat.stable_id), test_id=test_id)
        if not finding:
            continue
        current = str(finding.get("severity") or "")
        if current == prev_sev:
            # Analyst hasn't touched it — safe to move it to the new computed severity.
            if patch_finding(int(finding["id"]), {"severity": new_sev}):
                patched += 1
        else:
            # Analyst-owned value: never clobber; flag the divergence for review.
            tags = list(finding.get("tags") or [])
            if "severity-drift" not in tags:
                patch_finding(int(finding["id"]), {"tags": [*tags, "severity-drift"]})
    return patched


def mark_verified(
    kind: str, identifier: str, stable_id: str, *, test_id: int | None = None
) -> bool:
    """Penthound confirmed this threat by active testing -> set the Dojo finding ``verified=true``
    (+ a note). NEVER flips ``active`` — a false-positive/risk-accepted/closed finding must not
    be resurrected; it is set verified and surfaced for the analyst instead."""
    if not (verified_on_confirm_enabled() and is_enabled() and is_configured()):
        return False
    uid = unique_id(asset_key(kind, identifier), stable_id)
    finding = find_finding_by_uid(uid, test_id=test_id)
    if not finding or finding.get("verified"):
        return False
    return patch_finding(int(finding["id"]), {"verified": True})


# --------------------------------------------------------------------------- #
# Orchestrator (the P1 seam, called via asyncio.to_thread from api._persist)
# --------------------------------------------------------------------------- #
def push_threat_model(result: ThreatModelResult, asset_id: str, *, force: bool = False) -> None:
    """Push a just-persisted model to DefectDojo. Best-effort and idempotent: skips
    identical/older versions, guards against mass-closure from a degraded run, and caches
    the per-asset link so subsequent pushes reimport the same Test. Never raises. ``force``
    (the manual endpoint) bypasses the version + mass-closure guards."""
    if not (is_enabled() and is_configured()):
        return
    asset = store.get_asset(asset_id)
    if asset is None:
        return

    akey = asset_key(asset.kind, asset.identifier)
    versions = store.list_threat_model_versions(asset_id)
    current_version = versions[0]["version"] if versions else 1
    link = store.get_dojo_link(asset_id) or {}
    last_version = int(link.get("last_pushed_version") or 0)
    if not force and current_version <= last_version:
        return  # identical re-push or out-of-order: nothing new to declare

    # Mass-closure guard: a degraded run emitting a near-empty register + close_old would
    # wipe the Dojo register. Compare to the last pushed count; require the manual endpoint
    # (force=True) for a large intentional shrink.
    last_count = int(link.get("last_pushed_count") or 0)
    ratio = _mass_closure_ratio()
    shrank = bool(last_count and len(result.threats) < ratio * last_count)
    if not force and link.get("test_id") and shrank:
        logger.warning(
            "Lymer->DefectDojo: register shrank %d->%d (< %.0f%% of last); skipping "
            "auto-push for asset %s (force via manual push)",
            last_count,
            len(result.threats),
            ratio * 100,
            asset_id,
        )
        return

    # Severities we last pushed — captured BEFORE the link is overwritten, so the post-reimport
    # reconciler can tell an analyst edit from our own re-rate.
    prior_severities = dict(link.get("last_pushed_severities") or {})
    scan_date = datetime.now(UTC).strftime("%Y-%m-%d")
    payload = build_payload(result, akey, scan_date)
    test_id = link.get("test_id")
    reimported = False
    try:
        if test_id:
            try:
                resp = reimport_scan(payload, test_id=int(test_id), akey=akey, scan_date=scan_date)
                reimported = True
            except (requests.HTTPError, DefectDojoError) as exc:
                if not _is_404(exc):
                    raise
                # Test was deleted in Dojo: rebuild the link via a fresh import.
                logger.info("Lymer->DefectDojo: test %s gone; re-importing", test_id)
                resp = import_scan(
                    payload,
                    akey=akey,
                    engagement_name=_engagement_name(asset),
                    scan_date=scan_date,
                )
                test_id = _test_id_from_response(resp)
        else:
            resp = import_scan(
                payload, akey=akey, engagement_name=_engagement_name(asset), scan_date=scan_date
            )
            test_id = _test_id_from_response(resp)
    except Exception:  # noqa: BLE001 - best-effort; a push failure must never fail the re-model
        logger.warning("Lymer->DefectDojo push failed for asset %s", asset_id, exc_info=True)
        return

    # P2: reimport never rewrites matched findings, so reconcile same-id severity re-rates.
    if reimported and prior_severities:
        try:
            reconcile_severities(
                result, akey, prior_severities, test_id=int(test_id) if test_id else None
            )
        except Exception:  # noqa: BLE001 - reconciler is best-effort; push already succeeded
            logger.warning("Lymer->DefectDojo severity reconcile failed", exc_info=True)

    store.upsert_dojo_link(
        asset_id,
        test_id=test_id,
        last_pushed_version=current_version,
        last_pushed_count=len(result.threats),
        last_pushed_severities={t.stable_id: t.severity for t in result.threats},
    )
    delta = resp.get("statistics", {}).get("delta") if isinstance(resp, dict) else None
    logger.info(
        "Lymer->DefectDojo: pushed asset %s v%d (%d findings) test=%s delta=%s",
        asset_id,
        current_version,
        len(result.threats),
        test_id,
        delta,
    )


def _engagement_name(asset: Any) -> str:
    prefix = _cfg("lymer_defectdojo_engagement_prefix", "Lymer")
    label = (getattr(asset, "name", "") or getattr(asset, "identifier", "") or "system").strip()
    return f"{prefix}: {label}"


def _mass_closure_ratio() -> float:
    try:
        return max(0.0, min(1.0, float(_cfg("lymer_defectdojo_mass_closure_ratio", "0.5"))))
    except ValueError:
        return 0.5
