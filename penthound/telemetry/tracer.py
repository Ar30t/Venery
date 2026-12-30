import hashlib
import json
import logging
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Optional
from uuid import uuid4

from opentelemetry import trace
from opentelemetry.trace import SpanContext, SpanKind

from penthound.config import Config
from penthound.telemetry import posthog
from penthound.telemetry.flags import is_otel_enabled
from penthound.telemetry.utils import (
    TelemetrySanitizer,
    append_jsonl_record,
    bootstrap_otel,
    format_span_id,
    format_trace_id,
    get_events_write_lock,
)


try:
    from traceloop.sdk import Traceloop
except ImportError:  # pragma: no cover - exercised when dependency is absent
    Traceloop = None  # type: ignore[assignment,unused-ignore]


logger = logging.getLogger(__name__)

_tracers: dict[str, "Tracer"] = {}
_tracers_lock = threading.Lock()
# Legacy single "current" tracer pointer used as a fallback when no scan is
# resolvable from context (single-scan / host-thread callers and tests).
_global_tracer: Optional["Tracer"] = None

_OTEL_BOOTSTRAP_LOCK = threading.Lock()
_OTEL_BOOTSTRAPPED = False
_OTEL_REMOTE_ENABLED = False


def compute_finding_stable_id(
    title: str, endpoint: str | None = None, cwe: str | None = None
) -> str:
    """Deterministic 16-char id for a finding (sha256 prefix of title|endpoint|cwe).

    Mirrors Lymer's stable_id convention so a finding has a stable identity across
    runs — used for dedup/threading and as the join key for the Lymer↔Penthound
    correlation loop (venery/correlate.py).
    """
    basis = "|".join(
        [
            (title or "").strip().lower(),
            (endpoint or "").strip().lower(),
            (cwe or "").strip().upper(),
        ]
    )
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def register_tracer(scan_id: str, tracer: "Tracer") -> None:
    """Register a scan's tracer so it can be resolved by scan id."""
    with _tracers_lock:
        _tracers[scan_id] = tracer


def unregister_tracer(scan_id: str) -> None:
    """Drop a scan's tracer at teardown."""
    global _global_tracer  # noqa: PLW0603
    with _tracers_lock:
        removed = _tracers.pop(scan_id, None)
        if _global_tracer is removed:
            _global_tracer = None


def get_tracer(scan_id: str | None) -> Optional["Tracer"]:
    """Resolve a tracer by explicit scan id."""
    if scan_id is None:
        return None
    with _tracers_lock:
        return _tracers.get(scan_id)


def get_global_tracer() -> Optional["Tracer"]:
    """Resolve the current scan's tracer.

    Resolution order:
    1. The ``current_scan_id`` ContextVar (set at scan/sub-agent thread entry).
    2. The legacy ``_global_tracer`` pointer (single-scan / host-thread fallback).

    Concurrent scans always set the ContextVar in their own thread, so the
    fallback only applies to single-scan or context-less callers.
    """
    from penthound.tools.context import get_current_scan_id

    scan_id = get_current_scan_id()
    with _tracers_lock:
        if scan_id is not None:
            tracer = _tracers.get(scan_id)
            if tracer is not None:
                return tracer
        return _global_tracer


def set_global_tracer(tracer: Optional["Tracer"]) -> None:
    """Set the legacy current tracer and register it by run id when present."""
    global _global_tracer  # noqa: PLW0603
    _global_tracer = tracer
    if tracer is not None:
        register_tracer(tracer.run_id, tracer)


class Tracer:
    def __init__(self, run_name: str | None = None):
        self.run_name = run_name
        self.run_id = run_name or f"run-{uuid4().hex[:8]}"
        self.start_time = datetime.now(UTC).isoformat()
        self.end_time: str | None = None

        self.agents: dict[str, dict[str, Any]] = {}
        self.tool_executions: dict[int, dict[str, Any]] = {}
        self.chat_messages: list[dict[str, Any]] = []
        self.streaming_content: dict[str, str] = {}
        self.interrupted_content: dict[str, str] = {}
        self._stream_emit_last_at: dict[str, float] = {}
        self._stream_emit_last_len: dict[str, int] = {}

        self.vulnerability_reports: list[dict[str, Any]] = []
        # Proof-backed attack graph: judge-accepted findings as actions + recorded chains.
        from penthound.tools.reporting.attack_graph import AttackGraph

        self.attack_graph = AttackGraph()
        self._report_lock = threading.RLock()
        # Exploit-chaining (Tier 3): per-finding chaining metadata + confirmed kill-chains.
        self.exploit_nodes: dict[str, dict[str, Any]] = {}
        self.exploit_chains: list[dict[str, Any]] = []
        # Race-condition triage: enumerated auth-gated, state-changing endpoints,
        # which were probed, and the resulting coverage ratio (see record_race_triage).
        self.race_triage: list[dict[str, Any]] = []
        self.prior_findings_snapshot: list[dict[str, Any]] = []
        self.prior_validations: dict[str, dict[str, Any]] = {}
        self.final_scan_result: str | None = None

        self.scan_results: dict[str, Any] | None = None
        self.scan_config: dict[str, Any] | None = None
        self.run_metadata: dict[str, Any] = {
            "run_id": self.run_id,
            "run_name": self.run_name,
            "start_time": self.start_time,
            "end_time": None,
            "targets": [],
            "status": "running",
        }
        self._run_dir: Path | None = None
        self._events_file_path: Path | None = None
        self._next_execution_id = 1
        self._next_message_id = 1
        self._saved_vuln_ids: set[str] = set()
        self._run_completed_emitted = False
        self._telemetry_enabled = is_otel_enabled()
        self._sanitizer = TelemetrySanitizer()

        self._otel_tracer: Any = None
        self._remote_export_enabled = False

        self.caido_url: str | None = None
        self.vulnerability_found_callback: Callable[[dict[str, Any]], None] | None = None
        self.event_callback: Callable[[dict[str, Any]], None] | None = None

        self._setup_telemetry()
        self._emit_run_started_event()

    @property
    def events_file_path(self) -> Path:
        if self._events_file_path is None:
            self._events_file_path = self.get_run_dir() / "events.jsonl"
        return self._events_file_path

    def _active_events_file_path(self) -> Path:
        active = get_global_tracer()
        if active and active._events_file_path is not None:
            return active._events_file_path
        return self.events_file_path

    def _get_events_write_lock(self, output_path: Path | None = None) -> threading.Lock:
        path = output_path or self.events_file_path
        return get_events_write_lock(path)

    def _active_run_metadata(self) -> dict[str, Any]:
        active = get_global_tracer()
        if active:
            return active.run_metadata
        return self.run_metadata

    def _setup_telemetry(self) -> None:
        global _OTEL_BOOTSTRAPPED, _OTEL_REMOTE_ENABLED

        if not self._telemetry_enabled:
            self._otel_tracer = None
            self._remote_export_enabled = False
            return

        run_dir = self.get_run_dir()
        self._events_file_path = run_dir / "events.jsonl"
        base_url = (Config.get("traceloop_base_url") or "").strip()
        api_key = (Config.get("traceloop_api_key") or "").strip()
        headers_raw = Config.get("traceloop_headers") or ""

        (
            self._otel_tracer,
            self._remote_export_enabled,
            _OTEL_BOOTSTRAPPED,
            _OTEL_REMOTE_ENABLED,
        ) = bootstrap_otel(
            bootstrapped=_OTEL_BOOTSTRAPPED,
            remote_enabled_state=_OTEL_REMOTE_ENABLED,
            bootstrap_lock=_OTEL_BOOTSTRAP_LOCK,
            traceloop=Traceloop,
            base_url=base_url,
            api_key=api_key,
            headers_raw=headers_raw,
            output_path_getter=self._active_events_file_path,
            run_metadata_getter=self._active_run_metadata,
            sanitizer=self._sanitize_data,
            write_lock_getter=self._get_events_write_lock,
            tracer_name="penthound.telemetry.tracer",
        )

    def _set_association_properties(self, properties: dict[str, Any]) -> None:
        if Traceloop is None:
            return
        sanitized = self._sanitize_data(properties)
        try:
            Traceloop.set_association_properties(sanitized)
        except Exception:  # noqa: BLE001
            logger.debug("Failed to set Traceloop association properties")

    def _sanitize_data(self, data: Any, key_hint: str | None = None) -> Any:
        return self._sanitizer.sanitize(data, key_hint=key_hint)

    def _append_event_record(self, record: dict[str, Any]) -> None:
        try:
            append_jsonl_record(self.events_file_path, record)
        except OSError:
            logger.exception("Failed to append JSONL event record")

    def _enrich_actor(self, actor: dict[str, Any] | None) -> dict[str, Any] | None:
        if not actor:
            return None

        enriched = dict(actor)
        if "agent_name" in enriched:
            return enriched

        agent_id = enriched.get("agent_id")
        if not isinstance(agent_id, str):
            return enriched

        agent_data = self.agents.get(agent_id, {})
        agent_name = agent_data.get("name")
        if isinstance(agent_name, str) and agent_name:
            enriched["agent_name"] = agent_name

        return enriched

    def _notify_web_event(
        self,
        event_type: str,
        actor: dict[str, Any] | None = None,
        payload: Any | None = None,
        status: str | None = None,
    ) -> None:
        if not self.event_callback:
            return
        try:
            self.event_callback(
                {
                    "type": event_type,
                    "scan_id": self.run_id,
                    "timestamp": datetime.now(UTC).isoformat(),
                    "actor": actor,
                    "payload": payload,
                    "status": status,
                }
            )
        except Exception:  # noqa: BLE001
            logger.debug("Web event callback failed for %s", event_type, exc_info=True)

    def _emit_event(
        self,
        event_type: str,
        actor: dict[str, Any] | None = None,
        payload: Any | None = None,
        status: str | None = None,
        error: Any | None = None,
        source: str = "penthound.tracer",
        include_run_metadata: bool = False,
    ) -> None:
        self._notify_web_event(event_type, actor=actor, payload=payload, status=status)
        if not self._telemetry_enabled:
            return

        enriched_actor = self._enrich_actor(actor)
        sanitized_actor = self._sanitize_data(enriched_actor) if enriched_actor else None
        sanitized_payload = self._sanitize_data(payload) if payload is not None else None
        sanitized_error = self._sanitize_data(error) if error is not None else None

        trace_id: str | None = None
        span_id: str | None = None
        parent_span_id: str | None = None

        current_context = trace.get_current_span().get_span_context()
        if isinstance(current_context, SpanContext) and current_context.is_valid:
            parent_span_id = format_span_id(current_context.span_id)

        if self._otel_tracer is not None:
            try:
                with self._otel_tracer.start_as_current_span(
                    f"penthound.{event_type}",
                    kind=SpanKind.INTERNAL,
                ) as span:
                    span_context = span.get_span_context()
                    trace_id = format_trace_id(span_context.trace_id)
                    span_id = format_span_id(span_context.span_id)

                    span.set_attribute("penthound.event_type", event_type)
                    span.set_attribute("penthound.source", source)
                    span.set_attribute("penthound.run_id", self.run_id)
                    span.set_attribute("penthound.run_name", self.run_name or "")

                    if status:
                        span.set_attribute("penthound.status", status)
                    if sanitized_actor is not None:
                        span.set_attribute(
                            "penthound.actor",
                            json.dumps(sanitized_actor, ensure_ascii=False),
                        )
                    if sanitized_payload is not None:
                        span.set_attribute(
                            "penthound.payload",
                            json.dumps(sanitized_payload, ensure_ascii=False),
                        )
                    if sanitized_error is not None:
                        span.set_attribute(
                            "penthound.error",
                            json.dumps(sanitized_error, ensure_ascii=False),
                        )
            except Exception:  # noqa: BLE001
                logger.debug("Failed to create OTEL span for event type '%s'", event_type)

        if trace_id is None:
            trace_id = format_trace_id(uuid4().int & ((1 << 128) - 1)) or uuid4().hex
        if span_id is None:
            span_id = format_span_id(uuid4().int & ((1 << 64) - 1)) or uuid4().hex[:16]

        record = {
            "timestamp": datetime.now(UTC).isoformat(),
            "event_type": event_type,
            "run_id": self.run_id,
            "trace_id": trace_id,
            "span_id": span_id,
            "parent_span_id": parent_span_id,
            "actor": sanitized_actor,
            "payload": sanitized_payload,
            "status": status,
            "error": sanitized_error,
            "source": source,
        }
        if include_run_metadata:
            record["run_metadata"] = self._sanitize_data(self.run_metadata)
        self._append_event_record(record)

    def set_run_name(self, run_name: str) -> None:
        self.run_name = run_name
        self.run_id = run_name
        self.run_metadata["run_name"] = run_name
        self.run_metadata["run_id"] = run_name
        self._run_dir = None
        self._events_file_path = None
        self._run_completed_emitted = False
        self._set_association_properties({"run_id": self.run_id, "run_name": self.run_name or ""})
        self._emit_run_started_event()

    def _emit_run_started_event(self) -> None:
        local_jsonl_path = str(self.events_file_path) if self._telemetry_enabled else None
        self._emit_event(
            "run.started",
            payload={
                "run_name": self.run_name,
                "start_time": self.start_time,
                "local_jsonl_path": local_jsonl_path,
                "remote_export_enabled": self._remote_export_enabled,
            },
            status="running",
            include_run_metadata=True,
        )

    def get_run_dir(self) -> Path:
        if self._run_dir is None:
            runs_dir = Path.cwd() / "penthound_runs"
            runs_dir.mkdir(exist_ok=True)

            run_dir_name = self.run_name if self.run_name else self.run_id
            self._run_dir = runs_dir / run_dir_name
            self._run_dir.mkdir(exist_ok=True)

        return self._run_dir

    def add_vulnerability_report(  # noqa: PLR0912
        self,
        title: str,
        severity: str,
        description: str | None = None,
        impact: str | None = None,
        target: str | None = None,
        technical_analysis: str | None = None,
        poc_description: str | None = None,
        poc_script_code: str | None = None,
        remediation_steps: str | None = None,
        cvss: float | None = None,
        cvss_breakdown: dict[str, str] | None = None,
        endpoint: str | None = None,
        method: str | None = None,
        cve: str | None = None,
        cwe: str | None = None,
        code_locations: list[dict[str, Any]] | None = None,
        verified: bool = False,
        verification_evidence: dict[str, Any] | None = None,
        proof_status: str | None = None,
        judge_verdict: str | None = None,
        judge_reasons: list[str] | None = None,
        judge_checks: list[dict[str, Any]] | None = None,
        proof_certificate: dict[str, Any] | None = None,
        proof_certificate_id: str | None = None,
        preconditions: list[str] | None = None,
        capabilities_gained: list[str] | None = None,
    ) -> str:
        with self._report_lock:
            report_id = f"vuln-{len(self.vulnerability_reports) + 1:04d}"

            report: dict[str, Any] = {
                "id": report_id,
                # Deterministic identity for dedup/threading + the Lymer correlation loop.
                "stable_id": compute_finding_stable_id(title, endpoint, cwe),
                "title": title.strip(),
                "severity": severity.lower().strip(),
                "timestamp": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "verified": bool(verified),
            }

            if description:
                report["description"] = description.strip()
            if impact:
                report["impact"] = impact.strip()
            if target:
                report["target"] = target.strip()
            if technical_analysis:
                report["technical_analysis"] = technical_analysis.strip()
            if poc_description:
                report["poc_description"] = poc_description.strip()
            if poc_script_code:
                report["poc_script_code"] = poc_script_code.strip()
            if remediation_steps:
                report["remediation_steps"] = remediation_steps.strip()
            if cvss is not None:
                report["cvss"] = cvss
            if cvss_breakdown:
                report["cvss_breakdown"] = cvss_breakdown
            if endpoint:
                report["endpoint"] = endpoint.strip()
            if method:
                report["method"] = method.strip()
            if cve:
                report["cve"] = cve.strip()
            if cwe:
                report["cwe"] = cwe.strip()
            if code_locations:
                report["code_locations"] = code_locations
            if verification_evidence:
                report["verification_evidence"] = verification_evidence
            if proof_status:
                report["proof_status"] = proof_status
            if judge_verdict:
                report["judge_verdict"] = judge_verdict
            if judge_reasons is not None:
                report["judge_reasons"] = list(judge_reasons)
            if judge_checks is not None:
                report["judge_checks"] = list(judge_checks)
            if proof_certificate_id:
                report["proof_certificate_id"] = proof_certificate_id
            if preconditions:
                report["preconditions"] = list(preconditions)
            if capabilities_gained:
                report["capabilities_gained"] = list(capabilities_gained)

            self.vulnerability_reports.append(report)
        logger.info(f"Added vulnerability report: {report_id} - {title}")

        if proof_certificate:
            self._persist_proof_certificate(report_id, proof_certificate)
        if report.get("judge_verdict") == "accepted" or (
            judge_verdict is None and report.get("verified") is True
        ):
            self._record_action_in_graph(report)
        posthog.finding(severity)
        self._emit_event(
            "finding.created",
            payload={"report": report},
            status=report["severity"],
            source="penthound.findings",
        )

        if self.vulnerability_found_callback:
            self.vulnerability_found_callback(report)

        self.save_run_data()

        try:
            from penthound.integrations.defectdojo import push_finding

            push_finding(report, self)
        except Exception:  # noqa: BLE001
            logger.warning("DefectDojo push_finding failed", exc_info=True)

        return report_id

    def get_existing_vulnerabilities(self) -> list[dict[str, Any]]:
        return list(self.vulnerability_reports)

    def _persist_proof_certificate(self, report_id: str, certificate: dict[str, Any]) -> None:
        """Write proof certificate JSON to ``run_dir/proofs/<report_id>.json``."""
        try:
            payload = dict(certificate)
            payload["report_id"] = report_id
            proofs_dir = self.get_run_dir() / "proofs"
            proofs_dir.mkdir(exist_ok=True)
            (proofs_dir / f"{report_id}.json").write_text(
                json.dumps(payload, indent=2, default=str) + "\n", encoding="utf-8"
            )
        except Exception:  # noqa: BLE001
            logger.warning("Failed to persist proof certificate for %s", report_id, exc_info=True)

    def _record_action_in_graph(self, report: dict[str, Any]) -> None:
        try:
            from penthound.tools.reporting.attack_graph import action_from_report

            action = action_from_report(report)
            with self._report_lock:
                self.attack_graph.add_action(action)
            self._persist_attack_graph()
        except Exception:  # noqa: BLE001
            logger.warning("Failed to record finding in attack graph", exc_info=True)

    def _persist_attack_graph(self) -> None:
        try:
            with self._report_lock:
                if not self.attack_graph.actions and not self.attack_graph.chains:
                    return
                payload = self.attack_graph.to_dict()
            run_dir = self.get_run_dir()
            (run_dir / "attack_graph.json").write_text(
                json.dumps(payload, indent=2, default=str) + "\n", encoding="utf-8"
            )
        except Exception:  # noqa: BLE001
            logger.warning("Failed to persist attack_graph.json", exc_info=True)

    def get_attack_graph_model(self) -> Any:
        """Return a deep copy of the proof-backed attack graph for safe querying."""
        with self._report_lock:
            return self.attack_graph.model_copy(deep=True)

    def get_attack_graph_dict(self) -> dict[str, Any]:
        with self._report_lock:
            return self.attack_graph.to_dict()

    def add_exploit_node_metadata(
        self,
        report_id: str,
        *,
        preconditions: list[str] | None = None,
        capability_gained: list[str] | None = None,
        prerequisite_ids: list[str] | None = None,
        threat_stable_id: str | None = None,
    ) -> None:
        """Attach exploit-chaining metadata to an existing finding (best-effort)."""
        self.exploit_nodes[report_id] = {
            "preconditions": preconditions or [],
            "capability_gained": capability_gained or [],
            "prerequisite_ids": prerequisite_ids or [],
            "threat_stable_id": threat_stable_id,
        }

    def record_attack_chain(self, chain: dict[str, Any]) -> str:
        """Record a confirmed multi-step exploit chain (an ``AttackChain.model_dump()``).

        Emits a ``chain.created`` event and persists ``run_dir/exploit_chains.json``.
        Best-effort: a persistence error never drops the recorded chain.
        """
        with self._report_lock:
            self.exploit_chains.append(chain)
            if chain.get("judge_verdict") not in ("rejected", "needs_evidence"):
                try:
                    self.attack_graph.add_chain(chain)
                except Exception:  # noqa: BLE001
                    logger.warning("Failed to add chain to attack graph", exc_info=True)
        logger.info(
            "Recorded attack chain %s (%s steps, %s)",
            chain.get("chain_id"),
            len(chain.get("steps") or []),
            chain.get("chain_severity"),
        )
        self._emit_event(
            "chain.created",
            payload={"chain": chain},
            status=chain.get("chain_severity"),
            source="penthound.findings",
        )
        try:
            run_dir = self.get_run_dir()
            (run_dir / "exploit_chains.json").write_text(
                json.dumps(self.exploit_chains, indent=2) + "\n", encoding="utf-8"
            )
        except Exception:  # noqa: BLE001
            logger.warning("Failed to persist exploit_chains.json", exc_info=True)
        self._persist_attack_graph()
        return str(chain.get("chain_id") or "")

    def record_race_triage(self, triage: dict[str, Any]) -> str:
        """Record a race-condition triage: the enumerated auth-gated, state-changing
        endpoints, which were probed, and the resulting coverage ratio.

        Emits a ``race.triage`` event and persists ``run_dir/race_triage.json``.
        Best-effort: a persistence error never drops the recorded triage.
        """
        self.race_triage.append(triage)
        logger.info(
            "Recorded race triage %s (%s/%s endpoints probed, coverage %.0f%%)",
            triage.get("triage_id"),
            triage.get("probed"),
            triage.get("enumerated"),
            float(triage.get("coverage") or 0.0) * 100,
        )
        self._emit_event(
            "race.triage",
            payload={"triage": triage},
            status=f"coverage={triage.get('coverage')}",
            source="penthound.findings",
        )
        try:
            run_dir = self.get_run_dir()
            (run_dir / "race_triage.json").write_text(
                json.dumps(self.race_triage, indent=2) + "\n", encoding="utf-8"
            )
        except Exception:  # noqa: BLE001
            logger.warning("Failed to persist race_triage.json", exc_info=True)
        return str(triage.get("triage_id") or "")

    def get_unvalidated_prior_finding_ids(self) -> list[str]:
        validated = set(self.prior_validations.keys())
        return [
            str(finding.get("id"))
            for finding in self.prior_findings_snapshot
            if finding.get("id") and str(finding["id"]) not in validated
        ]

    def record_prior_validation(
        self,
        prior_finding_id: str,
        status: str,
        validation_notes: str,
        evidence: str | None = None,
    ) -> dict[str, Any]:
        prior_id = prior_finding_id.strip()
        if prior_id in self.prior_validations:
            raise ValueError(f"Prior finding '{prior_id}' was already validated")

        snapshot_ids = {str(f.get("id")) for f in self.prior_findings_snapshot if f.get("id")}
        if prior_id not in snapshot_ids:
            raise ValueError(f"Unknown prior finding id: {prior_id}")

        record = {
            "prior_finding_id": prior_id,
            "status": status,
            "validation_notes": validation_notes.strip(),
            "validated_at": datetime.now(UTC).isoformat(),
        }
        if evidence and evidence.strip():
            record["evidence"] = evidence.strip()

        self.prior_validations[prior_id] = record
        self._emit_event(
            "prior_finding.validated",
            payload={"validation": record},
            status=status,
            source="penthound.retest",
        )
        self.save_run_data()
        return record

    def update_scan_final_fields(
        self,
        executive_summary: str,
        methodology: str,
        technical_analysis: str,
        recommendations: str,
    ) -> None:
        self.scan_results = {
            "scan_completed": True,
            "executive_summary": executive_summary.strip(),
            "methodology": methodology.strip(),
            "technical_analysis": technical_analysis.strip(),
            "recommendations": recommendations.strip(),
            "success": True,
        }

        validation_section = self._format_prior_validation_summary()
        self.final_scan_result = f"""# Executive Summary

{executive_summary.strip()}

# Methodology

{methodology.strip()}

# Technical Analysis

{technical_analysis.strip()}

# Recommendations

{recommendations.strip()}
{validation_section}"""

        logger.info("Updated scan final fields")
        self._emit_event(
            "finding.reviewed",
            payload={
                "scan_completed": True,
                "vulnerability_count": len(self.vulnerability_reports),
            },
            status="completed",
            source="penthound.findings",
        )
        self.save_run_data(mark_complete=True)
        posthog.end(self, exit_reason="finished_by_tool")

    def log_agent_creation(
        self,
        agent_id: str,
        name: str,
        task: str,
        parent_id: str | None = None,
    ) -> None:
        agent_data: dict[str, Any] = {
            "id": agent_id,
            "name": name,
            "task": task,
            "status": "running",
            "parent_id": parent_id,
            "created_at": datetime.now(UTC).isoformat(),
            "updated_at": datetime.now(UTC).isoformat(),
            "tool_executions": [],
        }

        self.agents[agent_id] = agent_data
        self._emit_event(
            "agent.created",
            actor={"agent_id": agent_id, "agent_name": name},
            payload={"task": task, "parent_id": parent_id},
            status="running",
            source="penthound.agents",
        )

    def log_chat_message(
        self,
        content: str,
        role: str,
        agent_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        message_id = self._next_message_id
        self._next_message_id += 1

        message_data = {
            "message_id": message_id,
            "content": content,
            "role": role,
            "agent_id": agent_id,
            "timestamp": datetime.now(UTC).isoformat(),
            "metadata": metadata or {},
        }

        self.chat_messages.append(message_data)
        self._emit_event(
            "chat.message",
            actor={"agent_id": agent_id, "role": role},
            payload={"message_id": message_id, "content": content, "metadata": metadata or {}},
            status="logged",
            source="penthound.chat",
        )
        return message_id

    def log_tool_execution_start(
        self,
        agent_id: str,
        tool_name: str,
        args: dict[str, Any],
    ) -> int:
        execution_id = self._next_execution_id
        self._next_execution_id += 1

        now = datetime.now(UTC).isoformat()
        execution_data = {
            "execution_id": execution_id,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "args": args,
            "status": "running",
            "result": None,
            "timestamp": now,
            "started_at": now,
            "completed_at": None,
        }

        self.tool_executions[execution_id] = execution_data

        if agent_id in self.agents:
            self.agents[agent_id]["tool_executions"].append(execution_id)

        self._emit_event(
            "tool.execution.started",
            actor={
                "agent_id": agent_id,
                "tool_name": tool_name,
                "execution_id": execution_id,
            },
            payload={"args": args},
            status="running",
            source="penthound.tools",
        )

        return execution_id

    def update_tool_execution(
        self,
        execution_id: int,
        status: str,
        result: Any | None = None,
    ) -> None:
        if execution_id not in self.tool_executions:
            return

        tool_data = self.tool_executions[execution_id]
        tool_data["status"] = status
        tool_data["result"] = result
        tool_data["completed_at"] = datetime.now(UTC).isoformat()

        tool_name = str(tool_data.get("tool_name", "unknown"))
        agent_id = str(tool_data.get("agent_id", "unknown"))
        error_payload = result if status in {"error", "failed"} else None

        self._emit_event(
            "tool.execution.updated",
            actor={
                "agent_id": agent_id,
                "tool_name": tool_name,
                "execution_id": execution_id,
            },
            payload={"result": result},
            status=status,
            error=error_payload,
            source="penthound.tools",
        )

        if tool_name == "create_vulnerability_report":
            finding_status = "reviewed" if status == "completed" else "rejected"
            self._emit_event(
                "finding.reviewed",
                actor={"agent_id": agent_id, "tool_name": tool_name},
                payload={"execution_id": execution_id, "result": result},
                status=finding_status,
                error=error_payload,
                source="penthound.findings",
            )

    def update_agent_status(
        self,
        agent_id: str,
        status: str,
        error_message: str | None = None,
    ) -> None:
        if agent_id in self.agents:
            self.agents[agent_id]["status"] = status
            self.agents[agent_id]["updated_at"] = datetime.now(UTC).isoformat()
            if error_message:
                self.agents[agent_id]["error_message"] = error_message

        self._emit_event(
            "agent.status.updated",
            actor={"agent_id": agent_id},
            payload={"error_message": error_message},
            status=status,
            error=error_message,
            source="penthound.agents",
        )

    def set_scan_config(self, config: dict[str, Any]) -> None:
        self.scan_config = config
        if config.get("rerun"):
            self.prior_findings_snapshot = list(config.get("prior_findings", []))
            self.prior_validations = {}
            self.run_metadata["rerun"] = True
            if config.get("parent_run_id"):
                self.run_metadata["parent_run_id"] = config["parent_run_id"]
            if config.get("inherited_memory"):
                self.run_metadata["inherited_memory"] = config["inherited_memory"]
        self.run_metadata.update(
            {
                "targets": config.get("targets", []),
                "user_instructions": config.get("user_instructions", ""),
                "max_iterations": config.get("max_iterations", 300),
            }
        )
        self._set_association_properties(
            {
                "run_id": self.run_id,
                "run_name": self.run_name or "",
                "targets": config.get("targets", []),
                "max_iterations": config.get("max_iterations", 300),
            }
        )
        self._emit_event(
            "run.configured",
            payload={"scan_config": config},
            status="configured",
            source="penthound.run",
        )
        if config.get("rerun") and self.prior_findings_snapshot:
            try:
                self.save_run_data()
            except (OSError, RuntimeError):
                logger.debug("Early save for rerun snapshot failed", exc_info=True)

    def _format_prior_validation_summary(self) -> str:
        if not self.prior_findings_snapshot:
            return ""
        parent_id = (self.scan_config or {}).get("parent_run_id") or self.run_metadata.get(
            "parent_run_id"
        )
        lines = ["\n# Prior Finding Validation Summary\n"]
        if parent_id:
            lines.append(f"Parent run: {parent_id}\n")
        counts: dict[str, int] = {}
        for record in self.prior_validations.values():
            status = str(record.get("status", "unknown"))
            counts[status] = counts.get(status, 0) + 1
        for status, count in sorted(counts.items()):
            lines.append(f"- {status}: {count}")
        unvalidated = self.get_unvalidated_prior_finding_ids()
        if unvalidated:
            lines.append(f"- unvalidated: {len(unvalidated)}")
        lines.append("")
        for finding in self.prior_findings_snapshot:
            fid = str(finding.get("id", ""))
            validation = self.prior_validations.get(fid)
            if not validation:
                continue
            title = finding.get("title", "Untitled")
            status = validation.get("status", "unknown")
            lines.append(f"## {fid}: {title} — {status}")
            lines.append(str(validation.get("validation_notes", "")))
            lines.append("")
        return "\n".join(lines)

    def _persist_prior_artifacts(self, run_dir: Path) -> None:
        if not self.prior_findings_snapshot and not self.prior_validations:
            return
        snapshot_path = run_dir / "prior_findings_snapshot.json"
        with snapshot_path.open("w", encoding="utf-8") as f:
            json.dump(self.prior_findings_snapshot, f, indent=2, ensure_ascii=False, default=str)
        validations_path = run_dir / "prior_validations.json"
        with validations_path.open("w", encoding="utf-8") as f:
            json.dump(self.prior_validations, f, indent=2, ensure_ascii=False, default=str)

    def _persist_run_metadata(self, run_dir: Path) -> None:
        """Write run_metadata.json and agents_snapshot.json for historical reload."""
        metadata: dict[str, Any] = {
            **self.run_metadata,
            "scan_config": self.scan_config,
            "stats": self.get_total_llm_stats(),
        }
        dd_errors = self.run_metadata.get("defectdojo_errors")
        if dd_errors:
            metadata["defectdojo_errors"] = dd_errors

        metadata_path = run_dir / "run_metadata.json"
        with metadata_path.open("w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2, ensure_ascii=False, default=str)

        agents_path = run_dir / "agents_snapshot.json"
        with agents_path.open("w", encoding="utf-8") as f:
            json.dump({"agents": self.agents}, f, indent=2, ensure_ascii=False, default=str)

        self._persist_prior_artifacts(run_dir)

    def persist_running_metadata(self) -> None:
        """Write run_metadata.json early (status="running", incl. scan_config) so an
        interrupted scan is visible to startup reconciliation/resume.

        save_run_data() only persists at finalize, so without this a scan that dies
        mid-run leaves no run_metadata.json on disk — reconcile (which reads it) can
        neither fail nor resume it. Best-effort; never raises into the scan thread."""
        try:
            self._persist_run_metadata(self.get_run_dir())
        except Exception:  # noqa: BLE001
            logger.debug("Failed to persist running metadata for %s", self.run_id, exc_info=True)

    def save_run_data(self, mark_complete: bool = False) -> None:
        try:
            run_dir = self.get_run_dir()
            if self.prior_findings_snapshot:
                self._persist_prior_artifacts(run_dir)
            if mark_complete:
                if self.end_time is None:
                    self.end_time = datetime.now(UTC).isoformat()
                self.run_metadata["end_time"] = self.end_time
                self.run_metadata["status"] = "completed"

            if self.final_scan_result:
                penetration_test_report_file = run_dir / "penetration_test_report.md"
                with penetration_test_report_file.open("w", encoding="utf-8") as f:
                    f.write("# Security Penetration Test Report\n\n")
                    f.write(
                        f"**Generated:** {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}\n\n"
                    )
                    f.write(f"{self.final_scan_result}\n")
                logger.info(
                    "Saved final penetration test report to: %s",
                    penetration_test_report_file,
                )

            if self.vulnerability_reports:
                vuln_dir = run_dir / "vulnerabilities"
                vuln_dir.mkdir(exist_ok=True)

                new_reports = [
                    report
                    for report in self.vulnerability_reports
                    if report["id"] not in self._saved_vuln_ids
                ]

                severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
                sorted_reports = sorted(
                    self.vulnerability_reports,
                    key=lambda report: (
                        severity_order.get(report["severity"], 5),
                        report["timestamp"],
                    ),
                )

                for report in new_reports:
                    vuln_file = vuln_dir / f"{report['id']}.md"
                    with vuln_file.open("w", encoding="utf-8") as f:
                        f.write(f"# {report.get('title', 'Untitled Vulnerability')}\n\n")
                        f.write(f"**ID:** {report.get('id', 'unknown')}\n")
                        f.write(f"**Severity:** {report.get('severity', 'unknown').upper()}\n")
                        f.write(f"**Found:** {report.get('timestamp', 'unknown')}\n")
                        f.write(f"**Verified:** {'true' if report.get('verified') else 'false'}\n")

                        metadata_fields: list[tuple[str, Any]] = [
                            ("Target", report.get("target")),
                            ("Endpoint", report.get("endpoint")),
                            ("Method", report.get("method")),
                            ("CVE", report.get("cve")),
                            ("CWE", report.get("cwe")),
                        ]
                        cvss_score = report.get("cvss")
                        if cvss_score is not None:
                            metadata_fields.append(("CVSS", cvss_score))
                        if report.get("proof_status"):
                            metadata_fields.append(("Proof status", report.get("proof_status")))
                        if report.get("judge_verdict"):
                            metadata_fields.append(("Judge verdict", report.get("judge_verdict")))
                        if report.get("proof_certificate_id"):
                            metadata_fields.append(
                                ("Proof certificate", report.get("proof_certificate_id"))
                            )

                        for label, value in metadata_fields:
                            if value:
                                f.write(f"**{label}:** {value}\n")

                        f.write("\n## Description\n\n")
                        description = report.get("description") or "No description provided."
                        f.write(f"{description}\n\n")

                        if report.get("impact"):
                            f.write("## Impact\n\n")
                            f.write(f"{report['impact']}\n\n")

                        if report.get("technical_analysis"):
                            f.write("## Technical Analysis\n\n")
                            f.write(f"{report['technical_analysis']}\n\n")

                        if report.get("poc_description") or report.get("poc_script_code"):
                            f.write("## Proof of Concept\n\n")
                            if report.get("poc_description"):
                                f.write(f"{report['poc_description']}\n\n")
                            if report.get("poc_script_code"):
                                f.write("```\n")
                                f.write(f"{report['poc_script_code']}\n")
                                f.write("```\n\n")

                        if report.get("code_locations"):
                            f.write("## Code Analysis\n\n")
                            for i, loc in enumerate(report["code_locations"]):
                                prefix = f"**Location {i + 1}:**"
                                file_ref = loc.get("file", "unknown")
                                line_ref = ""
                                if loc.get("start_line") is not None:
                                    if loc.get("end_line") and loc["end_line"] != loc["start_line"]:
                                        line_ref = f" (lines {loc['start_line']}-{loc['end_line']})"
                                    else:
                                        line_ref = f" (line {loc['start_line']})"
                                f.write(f"{prefix} `{file_ref}`{line_ref}\n")
                                if loc.get("label"):
                                    f.write(f"  {loc['label']}\n")
                                if loc.get("snippet"):
                                    f.write(f"  ```\n  {loc['snippet']}\n  ```\n")
                                if loc.get("fix_before") or loc.get("fix_after"):
                                    f.write("\n  **Suggested Fix:**\n")
                                    f.write("```diff\n")
                                    if loc.get("fix_before"):
                                        for line in loc["fix_before"].splitlines():
                                            f.write(f"- {line}\n")
                                    if loc.get("fix_after"):
                                        for line in loc["fix_after"].splitlines():
                                            f.write(f"+ {line}\n")
                                    f.write("```\n")
                                f.write("\n")

                        if report.get("remediation_steps"):
                            f.write("## Remediation\n\n")
                            f.write(f"{report['remediation_steps']}\n\n")

                        evidence = report.get("verification_evidence")
                        if isinstance(evidence, dict) and evidence:
                            f.write("## PoC Verification Evidence\n\n")
                            for key in (
                                "verification_status",
                                "criterion_type",
                                "criterion_detail",
                                "status",
                                "reason",
                                "executor",
                                "poc_kind",
                                "exit_code",
                                "command",
                            ):
                                value = evidence.get(key)
                                if value is not None and value != "":
                                    f.write(f"- **{key.replace('_', ' ').title()}:** {value}\n")
                            if evidence.get("stdout"):
                                f.write("\n**Stdout:**\n\n```\n")
                                f.write(f"{evidence['stdout']}\n")
                                f.write("```\n\n")
                            if evidence.get("stderr"):
                                f.write("**Stderr:**\n\n```\n")
                                f.write(f"{evidence['stderr']}\n")
                                f.write("```\n\n")

                    self._saved_vuln_ids.add(report["id"])

                vuln_csv_file = run_dir / "vulnerabilities.csv"
                with vuln_csv_file.open("w", encoding="utf-8", newline="") as f:
                    import csv

                    fieldnames = ["id", "title", "severity", "timestamp", "file"]
                    writer = csv.DictWriter(f, fieldnames=fieldnames)
                    writer.writeheader()

                    for report in sorted_reports:
                        writer.writerow(
                            {
                                "id": report["id"],
                                "title": report["title"],
                                "severity": report["severity"].upper(),
                                "timestamp": report["timestamp"],
                                "file": f"vulnerabilities/{report['id']}.md",
                            }
                        )

                if new_reports:
                    logger.info(
                        "Saved %d new vulnerability report(s) to: %s",
                        len(new_reports),
                        vuln_dir,
                    )
                logger.info("Updated vulnerability index: %s", vuln_csv_file)

            self._persist_attack_graph()
            logger.info("📊 Essential scan data saved to: %s", run_dir)
            if mark_complete and not self._run_completed_emitted:
                self._emit_event(
                    "run.completed",
                    payload={
                        "duration_seconds": self._calculate_duration(),
                        "vulnerability_count": len(self.vulnerability_reports),
                    },
                    status="completed",
                    source="penthound.run",
                    include_run_metadata=True,
                )
                self._run_completed_emitted = True

            if mark_complete:
                try:
                    from penthound.integrations.defectdojo import try_push_scan_batch

                    try_push_scan_batch(self)
                except Exception:  # noqa: BLE001
                    logger.warning("DefectDojo try_push_scan_batch failed", exc_info=True)

            self._persist_run_metadata(run_dir)

        except (OSError, RuntimeError) as e:
            # A swallowed write failure here used to make a finding look saved
            # while nothing reached disk. Keep the run alive, but record the
            # failure so it is observable rather than silent.
            logger.exception("Failed to save scan data")
            self.run_metadata["persistence_error"] = str(e)

    def _calculate_duration(self) -> float:
        try:
            start = datetime.fromisoformat(self.start_time.replace("Z", "+00:00"))
            if self.end_time:
                end = datetime.fromisoformat(self.end_time.replace("Z", "+00:00"))
                return (end - start).total_seconds()
        except (ValueError, TypeError):
            pass
        return 0.0

    def get_agent_tools(self, agent_id: str) -> list[dict[str, Any]]:
        return [
            exec_data
            for exec_data in list(self.tool_executions.values())
            if exec_data.get("agent_id") == agent_id
        ]

    def get_real_tool_count(self) -> int:
        return sum(
            1
            for exec_data in list(self.tool_executions.values())
            if exec_data.get("tool_name") not in ["scan_start_info", "subagent_start_info"]
        )

    def get_total_llm_stats(self) -> dict[str, Any]:
        from penthound.tools.agents_graph.agents_graph_actions import collect_llm_stats

        total_stats = collect_llm_stats(self.run_id)
        total_stats["cost"] = round(float(total_stats["cost"]), 4)

        return {
            "total": total_stats,
            "total_tokens": int(total_stats["input_tokens"]) + int(total_stats["output_tokens"]),
        }

    def update_streaming_content(self, agent_id: str, content: str) -> None:
        import time

        self.streaming_content[agent_id] = content
        now = time.monotonic()
        last_at = self._stream_emit_last_at.get(agent_id, 0.0)
        last_len = self._stream_emit_last_len.get(agent_id, 0)
        grew = len(content) - last_len
        should_emit = (
            grew >= 12
            or (now - last_at) >= 0.12
            or content.endswith(("\n", ".", "!", "?", ":", "`"))
        )
        if not should_emit:
            return
        self._stream_emit_last_at[agent_id] = now
        self._stream_emit_last_len[agent_id] = len(content)
        self._notify_web_event(
            "stream.delta",
            actor={"agent_id": agent_id},
            payload={"content": content},
        )

    def clear_streaming_content(self, agent_id: str) -> None:
        had_content = bool(self.streaming_content.get(agent_id))
        self.streaming_content.pop(agent_id, None)
        self._stream_emit_last_at.pop(agent_id, None)
        self._stream_emit_last_len.pop(agent_id, None)
        if had_content:
            self._notify_web_event(
                "stream.end",
                actor={"agent_id": agent_id},
            )

    def get_streaming_content(self, agent_id: str) -> str | None:
        return self.streaming_content.get(agent_id)

    def finalize_streaming_as_interrupted(self, agent_id: str) -> str | None:
        content = self.streaming_content.pop(agent_id, None)
        if content and content.strip():
            self.interrupted_content[agent_id] = content
            self.log_chat_message(
                content=content,
                role="assistant",
                agent_id=agent_id,
                metadata={"interrupted": True},
            )
            return content

        return self.interrupted_content.pop(agent_id, None)

    def cleanup(self) -> None:
        self.save_run_data(mark_complete=True)
