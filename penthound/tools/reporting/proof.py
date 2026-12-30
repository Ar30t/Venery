"""Proof certificates for Penthound findings.

A finding's proof is not just a boolean: it is a reproducible, hash-addressed
record of *what* was executed, *what* oracle criterion was declared, *what*
evidence was captured, and which verdict the harness reached. The certificate is
built deterministically from those inputs (its digest excludes metadata such as
the timestamp and the report id) so the same proof always yields the same
``certificate_id`` and downstream artifacts (attack graph, reports, DefectDojo)
can reference it.

Pure and deterministic — no I/O.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


ProofStatus = Literal["proven", "refuted", "unverified"]
JudgeVerdict = Literal["accepted", "needs_evidence", "rejected"]

PROOF_SCHEMA_VERSION = 1


def canonical_json(value: Any) -> str:
    """Stable JSON encoding for hashing (sorted keys, compact separators)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def sha256_text(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    return hashlib.sha256(stripped.encode("utf-8")).hexdigest()


def criterion_type_of(success_criterion: str | dict[str, Any] | None) -> str | None:
    """Extract the criterion type from an XML string or pre-parsed dict."""
    if success_criterion is None:
        return None
    if isinstance(success_criterion, dict):
        ctype = str(success_criterion.get("type") or "").strip().lower()
        return ctype or None
    match = re.search(r"<type>\s*(.*?)\s*</type>", success_criterion, re.DOTALL)
    if not match:
        return None
    ctype = match.group(1).strip().lower()
    return ctype or None


def _normalize_criterion_for_hash(
    success_criterion: str | dict[str, Any] | None,
) -> str | dict[str, Any] | None:
    if success_criterion is None:
        return None
    if isinstance(success_criterion, str):
        stripped = success_criterion.strip()
        return stripped or None
    return success_criterion


def _criterion_sha256(success_criterion: str | dict[str, Any] | None) -> str | None:
    normalized = _normalize_criterion_for_hash(success_criterion)
    if isinstance(normalized, dict):
        return sha256_json(normalized)
    return sha256_text(normalized)


def _digest_payload(
    *,
    proof_status: str,
    poc_kind: str,
    criterion_type: str | None,
    poc_sha256: str | None,
    criterion_sha256: str | None,
    control_sha256: str | None,
    evidence_sha256: str,
    verification_evidence: dict[str, Any],
) -> dict[str, Any]:
    return {
        "schema_version": PROOF_SCHEMA_VERSION,
        "proof_status": proof_status,
        "poc_kind": poc_kind,
        "criterion_type": criterion_type,
        "poc_sha256": poc_sha256,
        "criterion_sha256": criterion_sha256,
        "control_sha256": control_sha256,
        "evidence_sha256": evidence_sha256,
        "verification_evidence": verification_evidence,
    }


class ProofCertificate(BaseModel):
    """Hash-addressed certificate of a machine-checked PoC proof."""

    schema_version: int = PROOF_SCHEMA_VERSION
    certificate_id: str
    digest: str
    generated_at: str
    report_id: str | None = None
    proof_status: ProofStatus = "unverified"
    poc_kind: str = "shell"
    criterion_type: str | None = None
    poc_sha256: str | None = None
    criterion_sha256: str | None = None
    control_sha256: str | None = None
    evidence_sha256: str
    verification_evidence: dict[str, Any] = Field(default_factory=dict)


def build_proof_certificate(
    *,
    verification_status: str,
    verification_evidence: dict[str, Any] | None,
    poc_script_code: str | None,
    success_criterion: str | dict[str, Any] | None,
    control_script_code: str | None = None,
    poc_kind: str = "shell",
    report_id: str | None = None,
    generated_at: str | None = None,
) -> ProofCertificate:
    """Build a deterministic proof certificate for a verification result."""
    status: ProofStatus = (
        verification_status
        if verification_status in ("proven", "refuted", "unverified")
        else "unverified"
    )
    evidence = dict(verification_evidence or {})
    poc_hash = sha256_text(poc_script_code)
    criterion_hash = _criterion_sha256(success_criterion)
    control_hash = sha256_text(control_script_code)
    evidence_hash = sha256_json(evidence)
    ctype = criterion_type_of(success_criterion)
    payload = _digest_payload(
        proof_status=status,
        poc_kind=poc_kind,
        criterion_type=ctype,
        poc_sha256=poc_hash,
        criterion_sha256=criterion_hash,
        control_sha256=control_hash,
        evidence_sha256=evidence_hash,
        verification_evidence=evidence,
    )
    digest = sha256_json(payload)
    return ProofCertificate(
        certificate_id=f"proof-{digest[:16]}",
        digest=digest,
        generated_at=generated_at or datetime.now(UTC).isoformat(),
        report_id=report_id,
        proof_status=status,
        poc_kind=poc_kind,
        criterion_type=ctype,
        poc_sha256=poc_hash,
        criterion_sha256=criterion_hash,
        control_sha256=control_hash,
        evidence_sha256=evidence_hash,
        verification_evidence=evidence,
    )


def verify_certificate(certificate: ProofCertificate | dict[str, Any]) -> bool:
    """Recompute and check a certificate's digest/id (detects tampering)."""
    try:
        cert = (
            certificate
            if isinstance(certificate, ProofCertificate)
            else ProofCertificate.model_validate(certificate)
        )
    except Exception:  # noqa: BLE001 - malformed input is simply not a valid cert
        return False
    payload = _digest_payload(
        proof_status=cert.proof_status,
        poc_kind=cert.poc_kind,
        criterion_type=cert.criterion_type,
        poc_sha256=cert.poc_sha256,
        criterion_sha256=cert.criterion_sha256,
        control_sha256=cert.control_sha256,
        evidence_sha256=cert.evidence_sha256,
        verification_evidence=cert.verification_evidence,
    )
    digest = sha256_json(payload)
    return digest == cert.digest and cert.certificate_id == f"proof-{digest[:16]}"
