"""Orchestrates penetration test scans for the Web UI."""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import os
import shutil
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import litellm
from docker.errors import DockerException

from penthound.agents.PenthoundAgent import PenthoundAgent
from penthound.agents.state import AgentState
from penthound.config import Config
from penthound.config.config import resolve_llm_config
from penthound.llm.config import LLMConfig
from penthound.llm.utils import resolve_penthound_model
from penthound.runtime import has_live_sandbox
from penthound.runtime.constants import get_host_gateway_hostname
from penthound.telemetry.tracer import (
    Tracer,
    get_tracer,
    register_tracer,
    unregister_tracer,
)
from penthound.utils.scan import (
    RepositoryCloneError,
    assign_workspace_subdirs,
    check_docker_connection,
    clone_repository,
    collect_local_sources,
    generate_run_name,
    image_exists,
    infer_target_type,
    public_repo_url,
    resolve_diff_scope_context,
    resolve_local_code_path,
    rewrite_localhost_targets,
    sanitize_git_repository_credentials,
    validate_llm_response,
)
from penthound.web.schemas import ScanCreateRequest, ScanRerunRequest
from penthound.web.services.events import event_bus
from penthound.web.services.run_loader import (
    append_scan_event,
    get_run_dir,
    is_scan_active,
    load_agents_snapshot,
    load_attack_graph,
    load_findings,
    load_proof_certificate,
    load_run_metadata,
    load_run_summary,
    load_scan_events,
)
from penthound.web.services.run_memory import copy_parent_run_memory
from penthound.web.services.scan_checkpoint import load_checkpoint


logger = logging.getLogger(__name__)

# Transient "typing" events that drive the live stream UI but carry no replay
# value (formatFeedEvent ignores them) — keep them off disk so scan_events.jsonl
# isn't flooded with cumulative-content deltas and history backfill stays small.
_TRANSIENT_EVENT_TYPES = frozenset({"stream.delta", "stream.end"})


class ScanActiveError(Exception):
    """Raised when delete is attempted on a running scan."""


class ScanNotRerunnableError(Exception):
    """Raised when a scan cannot be used as a rerun parent."""


@dataclass
class ScanRecord:
    scan_id: str
    run_name: str
    status: str = "pending"
    error: str | None = None
    targets_info: list[dict[str, Any]] = field(default_factory=list)
    thread: threading.Thread | None = None
    tracer: Tracer | None = None
    finalized: bool = False


class ScanManager:
    def __init__(self) -> None:
        self._scans: dict[str, ScanRecord] = {}
        self._lock = threading.Lock()

    def list_scans(self) -> list[dict[str, Any]]:
        runs_dir = Path("penthound_runs")
        summaries: list[dict[str, Any]] = []

        with self._lock:
            active = {sid: rec for sid, rec in self._scans.items()}

        for scan_id, rec in active.items():
            summaries.append(self._record_to_summary(scan_id, rec))

        if runs_dir.exists():
            for run_dir in sorted(runs_dir.iterdir(), reverse=True):
                if not run_dir.is_dir():
                    continue
                run_name = run_dir.name
                if any(s["id"] == run_name for s in summaries):
                    continue
                summaries.append(self._summary_from_disk(run_name, run_dir))

        return summaries

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self._lock:
            rec = self._scans.get(scan_id)
        if rec:
            return self._record_to_detail(scan_id, rec)
        run_dir = get_run_dir(scan_id)
        if run_dir:
            return self._summary_from_disk(scan_id, run_dir, detailed=True)
        return None

    def get_findings(self, scan_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rec = self._scans.get(scan_id)
            if rec and rec.tracer:
                return list(rec.tracer.vulnerability_reports)
        tracer = get_tracer(scan_id)
        if tracer and tracer.run_id == scan_id:
            return list(tracer.vulnerability_reports)
        run_dir = get_run_dir(scan_id)
        if not run_dir:
            return []
        return load_findings(run_dir)

    def get_attack_graph(self, scan_id: str) -> dict[str, Any]:
        with self._lock:
            rec = self._scans.get(scan_id)
        if rec and rec.tracer:
            return rec.tracer.get_attack_graph_dict()
        tracer = get_tracer(scan_id)
        if tracer and tracer.run_id == scan_id:
            return tracer.get_attack_graph_dict()
        run_dir = get_run_dir(scan_id)
        if not run_dir:
            return {
                "graph_version": 1,
                "initial_facts": ["external_access"],
                "actions": {},
                "chains": [],
                "edges": [],
            }
        return load_attack_graph(run_dir)

    def get_proof_certificate(self, scan_id: str, report_id: str) -> dict[str, Any] | None:
        run_dir = get_run_dir(scan_id)
        if not run_dir:
            return None
        return load_proof_certificate(run_dir, report_id)

    def get_agents(self, scan_id: str) -> dict[str, Any]:
        with self._lock:
            rec = self._scans.get(scan_id)
            if rec and rec.tracer:
                return {"agents": rec.tracer.agents}
        tracer = get_tracer(scan_id)
        if tracer and tracer.run_id == scan_id:
            return {"agents": tracer.agents}
        run_dir = get_run_dir(scan_id)
        if not run_dir:
            return {"agents": {}}
        return load_agents_snapshot(run_dir)

    def get_events(self, scan_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rec = self._scans.get(scan_id)
        if rec and is_scan_active(rec.status):
            return []
        run_dir = get_run_dir(scan_id)
        if not run_dir:
            return []
        return load_scan_events(run_dir)

    def get_prior_validations(self, scan_id: str) -> dict[str, Any]:
        with self._lock:
            rec = self._scans.get(scan_id)
        if rec and rec.tracer:
            return {
                "prior_findings": list(rec.tracer.prior_findings_snapshot),
                "validations": dict(rec.tracer.prior_validations),
            }
        run_dir = get_run_dir(scan_id)
        if not run_dir:
            return {"prior_findings": [], "validations": {}}
        snapshot_path = run_dir / "prior_findings_snapshot.json"
        validations_path = run_dir / "prior_validations.json"
        prior_findings: list[dict[str, Any]] = []
        validations: dict[str, Any] = {}
        if snapshot_path.exists():
            try:
                data = json.loads(snapshot_path.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    prior_findings = data
            except (OSError, json.JSONDecodeError):
                logger.debug("Failed to read prior_findings_snapshot", exc_info=True)
        if validations_path.exists():
            try:
                data = json.loads(validations_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    validations = data
            except (OSError, json.JSONDecodeError):
                logger.debug("Failed to read prior_validations", exc_info=True)
        return {"prior_findings": prior_findings, "validations": validations}

    @staticmethod
    def _compact_prior_finding(report: dict[str, Any]) -> dict[str, Any]:
        compact: dict[str, Any] = {
            "id": report.get("id"),
            "title": report.get("title"),
            "severity": report.get("severity"),
        }
        for key in ("target", "endpoint", "cwe", "cvss"):
            if report.get(key) is not None:
                compact[key] = report[key]
        return compact

    @staticmethod
    def _build_retest_instruction_block(
        parent_scan_id: str,
        prior_findings: list[dict[str, Any]],
        user_instructions: str | None,
        inherited_memory: dict[str, Any] | None = None,
    ) -> str:
        lines = [
            "## Rerun validation mode",
            f"Parent run: {parent_scan_id}",
            f"Prior findings to validate: {len(prior_findings)}",
            "",
            "You MUST call validate_prior_finding for every prior finding ID before finish_scan.",
            "Statuses: confirmed, fixed, not_reproducible, partial.",
            "After validating all prior findings, perform deep analysis per user instructions below,",
            "then hunt for regressions and NEW vulnerabilities beyond the prior list.",
            "",
            "Prior findings:",
        ]
        for finding in prior_findings:
            fid = finding.get("id", "?")
            title = finding.get("title", "Untitled")
            sev = finding.get("severity", "unknown")
            target = finding.get("target") or finding.get("endpoint") or ""
            suffix = f" ({target})" if target else ""
            lines.append(f"- {fid}: [{sev}] {title}{suffix}")

        memory = inherited_memory or {}
        notes_events = int(memory.get("notes_events") or 0)
        wiki_files = memory.get("wiki_files") or []
        prior_reports = memory.get("prior_report_files") or []
        if notes_events or wiki_files or prior_reports:
            lines.extend(["", "## Inherited memory from parent run"])
            if notes_events or wiki_files:
                lines.append(
                    f"Notes and wiki from parent `{parent_scan_id}` were copied into this run."
                )
                lines.append("Use `list_notes` and wiki pages for recon/methodology context.")
                if wiki_files:
                    lines.append(f"Wiki files: {', '.join(str(f) for f in wiki_files)}")
            if prior_reports:
                lines.append(
                    "Full prior reports are in `prior_findings/` — read each file before validating that ID."
                )
                lines.append(f"Prior report files: {', '.join(str(f) for f in prior_reports)}")

        if user_instructions and user_instructions.strip():
            lines.extend(["", "## User instructions for this rerun", user_instructions.strip()])
        return "\n".join(lines)

    def _launch_scan_record(
        self,
        *,
        run_name: str,
        targets_info: list[dict[str, Any]],
        scan_config: dict[str, Any],
        llm_config: LLMConfig,
        local_sources: list[str] | None = None,
    ) -> ScanRecord:
        agent_config: dict[str, Any] = {
            "llm_config": llm_config,
            "max_iterations": 300,
        }
        if local_sources:
            agent_config["local_sources"] = local_sources
        if scan_config.get("connector_id"):
            agent_config["connector_id"] = scan_config["connector_id"]

        tracer = Tracer(run_name)
        tracer.set_scan_config(scan_config)

        try:
            from penthound.integrations.defectdojo import ensure_test

            ensure_test(tracer)
        except Exception:  # noqa: BLE001
            logger.warning("DefectDojo ensure_test failed", exc_info=True)

        record = ScanRecord(
            scan_id=run_name,
            run_name=run_name,
            status="starting",
            targets_info=targets_info,
            tracer=tracer,
        )

        def on_event(event: dict[str, Any]) -> None:
            self._publish_event(run_name, event)
            self._maybe_finalize_scan_from_event(record, event)

        tracer.event_callback = on_event
        tracer.vulnerability_found_callback = lambda report: on_event(
            {
                "type": "finding.created",
                "scan_id": run_name,
                "timestamp": datetime.now(UTC).isoformat(),
                "payload": {"report": report},
            }
        )
        register_tracer(run_name, tracer)

        thread = threading.Thread(
            target=self._run_scan_thread,
            args=(agent_config, scan_config, record),
            name=f"penthound-scan-{run_name}",
            daemon=True,
        )
        record.thread = thread

        with self._lock:
            self._scans[run_name] = record

        thread.start()
        return record

    def start_rerun(self, parent_scan_id: str, request: ScanRerunRequest) -> ScanRecord:
        self._validate_prerequisites()
        self._ensure_runtime_ready()

        with self._lock:
            parent_rec = self._scans.get(parent_scan_id)
        if parent_rec and is_scan_active(parent_rec.status):
            raise ScanNotRerunnableError("Stop the parent scan before starting a rerun")

        parent_dir = get_run_dir(parent_scan_id)
        if not parent_dir:
            raise ScanNotRerunnableError(f"Parent scan not found: {parent_scan_id}")

        parent_summary = load_run_summary(parent_dir)
        parent_status = str(parent_summary.get("status", "unknown"))
        if is_scan_active(parent_status):
            raise ScanNotRerunnableError("Parent scan is still active")

        parent_metadata = load_run_metadata(parent_dir) or {}
        parent_scan_config = parent_metadata.get("scan_config") or {}
        if not parent_scan_config.get("targets"):
            parent_detail = self.get_scan(parent_scan_id)
            if parent_detail and parent_detail.get("scan_config"):
                parent_scan_config = parent_detail["scan_config"]

        targets_info = copy.deepcopy(parent_scan_config.get("targets", []))
        if not targets_info:
            raise ScanNotRerunnableError("Parent scan has no target configuration to rerun")
        for target_info in targets_info:
            if target_info["type"] == "local_code":
                details = target_info["details"]
                details["target_path"] = resolve_local_code_path(details["target_path"])

        prior_reports = load_findings(parent_dir)
        if not prior_reports:
            raise ValueError("Parent scan has no findings to validate")

        prior_findings = [self._compact_prior_finding(r) for r in prior_reports]

        assign_workspace_subdirs(targets_info)
        rewrite_localhost_targets(targets_info, get_host_gateway_hostname())
        run_name = generate_run_name(targets_info)

        child_dir = Path("penthound_runs") / run_name
        inherited_memory = copy_parent_run_memory(
            parent_dir,
            child_dir,
            parent_run_id=parent_scan_id,
        )

        parent_diff_scope = parent_scan_config.get("diff_scope") or {}
        scope_mode = "diff" if parent_diff_scope.get("active") else "full"
        diff_base = None
        if scope_mode == "diff":
            for repo_scope in parent_diff_scope.get("repos", []):
                if repo_scope.get("base_ref"):
                    diff_base = repo_scope["base_ref"]
                    break

        for target_info in targets_info:
            if target_info["type"] == "repository":
                repo_url = target_info["details"]["target_repo"]
                dest_name = target_info["details"].get("workspace_subdir")
                try:
                    cloned_path = clone_repository(
                        repo_url,
                        run_name,
                        dest_name,
                        branch=None,
                        shallow=scope_mode != "diff",
                    )
                except RepositoryCloneError as e:
                    hint = " Check Settings for a Git PAT if this is a private repository."
                    detail = str(e)
                    if e.stderr:
                        detail = f"{detail}\n{e.stderr.strip()}"
                    raise RuntimeError(f"{detail}{hint}") from e
                target_info["details"]["cloned_repo_path"] = cloned_path
                if scope_mode == "diff" and diff_base:
                    from penthound.utils.scan import prepare_repo_for_diff_scope

                    prepare_repo_for_diff_scope(Path(cloned_path), diff_base)
                sanitize_git_repository_credentials(Path(cloned_path), public_repo_url(repo_url))

        local_sources = collect_local_sources(targets_info)
        diff_scope = resolve_diff_scope_context(
            local_sources=local_sources,
            scope_mode=scope_mode,
            diff_base=diff_base,
            non_interactive=True,
        )

        instruction = self._build_retest_instruction_block(
            parent_scan_id,
            prior_findings,
            request.instructions,
            inherited_memory,
        )
        if diff_scope.instruction_block:
            instruction = f"{diff_scope.instruction_block}\n\n{instruction}"

        scan_config = {
            "scan_id": run_name,
            "targets": targets_info,
            "user_instructions": instruction,
            "run_name": run_name,
            "diff_scope": diff_scope.metadata,
            "parent_run_id": parent_scan_id,
            "rerun": True,
            "prior_findings": prior_findings,
            "inherited_memory": inherited_memory,
            # Preserve the Lymer seed across retests, so a rerun still stamps
            # confirmed findings with the predicted threats' stable_ids (P4b).
            "seed_threats": parent_scan_config.get("seed_threats") or [],
        }

        llm_skills = ["root_agent", "coordination/retest_prior_findings"]
        llm_config = LLMConfig(
            scan_mode=request.scan_mode,
            interactive=True,
            is_whitebox=bool(local_sources),
            skills=llm_skills,
        )

        return self._launch_scan_record(
            run_name=run_name,
            targets_info=targets_info,
            scan_config=scan_config,
            llm_config=llm_config,
            local_sources=local_sources or None,
        )

    def send_message(self, scan_id: str, agent_id: str, message: str) -> dict[str, Any]:
        from penthound.tools.agents_graph.agents_graph_actions import send_user_message_to_agent

        with self._lock:
            rec = self._scans.get(scan_id)
            tracer = rec.tracer if rec else None
        if tracer is None:
            tracer = get_tracer(scan_id)
        if tracer:
            tracer.log_chat_message(content=message, role="user", agent_id=agent_id)
        result = send_user_message_to_agent(agent_id, message, scan_id=scan_id)
        return result

    def preview_diff_scope(
        self,
        repo_url: str,
        *,
        branch: str | None = None,
        diff_base: str | None = None,
    ) -> dict[str, Any]:
        from penthound.utils.scan import preview_diff_scope_for_repo

        try:
            return preview_diff_scope_for_repo(
                repo_url,
                branch=branch,
                diff_base=diff_base,
            )
        except RepositoryCloneError as e:
            detail = str(e)
            if e.stderr:
                detail = f"{detail}\n{e.stderr.strip()}"
            raise RuntimeError(detail) from e

    def _publish_event(self, scan_id: str, event: dict[str, Any]) -> None:
        # Ensure every event carries a timestamp so the UI can dedup the
        # history/live replay overlap. Events emitted as bare dicts here (e.g.
        # agent.stopped, run.*) otherwise have no stable identity and can render
        # twice when a viewer joins mid-scan.
        event.setdefault("timestamp", datetime.now(UTC).isoformat())
        event_bus.publish(scan_id, event)
        # Transient typing deltas are live-only — never persist them.
        if event.get("type") in _TRANSIENT_EVENT_TYPES:
            return
        # Persist for WebSocket history replay. append_scan_event creates the run
        # dir if it doesn't exist yet, so early events (e.g. run.started, emitted
        # before the Tracer writes anything — the default when telemetry is off)
        # are captured instead of being silently dropped from the replay.
        run_dir = Path("penthound_runs") / scan_id
        try:
            append_scan_event(run_dir, event)
        except Exception:  # noqa: BLE001
            logger.debug("Failed to persist scan event", exc_info=True)

    def get_persisted_events(self, scan_id: str) -> list[dict[str, Any]]:
        """All persisted events for a scan from disk, regardless of run state.

        Used to backfill a viewer joining a *running* scan mid-flight; get_events
        intentionally returns [] while active for the REST surface, but the live
        WebSocket replays this so the feed isn't empty on open."""
        run_dir = get_run_dir(scan_id)
        if not run_dir:
            return []
        return load_scan_events(run_dir)

    def start_scan(self, request: ScanCreateRequest) -> ScanRecord:
        self._validate_prerequisites()
        self._ensure_runtime_ready()

        # Fail fast (before cloning/warmup) if a connector is named: it must exist and
        # every target must be inside its allowlist (hard scope, also enforced at NAT).
        connector_id = request.connector_id
        if connector_id:
            from penthound.web.auth.connectors import connector_registry

            connector = connector_registry.get(connector_id)
            if connector is None:
                raise ValueError(f"Unknown connector {connector_id!r}.")
            out_of_scope = [t for t in request.targets if not connector.scope_allows(t)]
            if out_of_scope:
                raise ValueError(
                    f"Target(s) outside connector {connector_id!r} scope: {', '.join(out_of_scope)}"
                )

        targets_info: list[dict[str, Any]] = []
        for target in request.targets:
            try:
                target_type, target_dict = infer_target_type(target)
            except ValueError as e:
                raise RuntimeError(str(e)) from e
            if target_type == "local_code":
                display_target = resolve_local_code_path(target_dict["target_path"])
                target_dict["target_path"] = display_target
            else:
                display_target = target
            targets_info.append(
                {"type": target_type, "details": target_dict, "original": display_target}
            )

        assign_workspace_subdirs(targets_info)
        rewrite_localhost_targets(targets_info, get_host_gateway_hostname())
        run_name = generate_run_name(targets_info)

        for target_info in targets_info:
            if target_info["type"] == "repository":
                repo_url = target_info["details"]["target_repo"]
                dest_name = target_info["details"].get("workspace_subdir")
                try:
                    cloned_path = clone_repository(
                        repo_url,
                        run_name,
                        dest_name,
                        branch=request.branch,
                        shallow=request.scope_mode != "diff",
                    )
                except RepositoryCloneError as e:
                    hint = " Check Settings for a Git PAT if this is a private repository."
                    detail = str(e)
                    if e.stderr:
                        detail = f"{detail}\n{e.stderr.strip()}"
                    raise RuntimeError(f"{detail}{hint}") from e
                target_info["details"]["cloned_repo_path"] = cloned_path
                if request.scope_mode == "diff":
                    from penthound.utils.scan import prepare_repo_for_diff_scope

                    prepare_repo_for_diff_scope(Path(cloned_path), request.diff_base)
                sanitize_git_repository_credentials(Path(cloned_path), public_repo_url(repo_url))

        local_sources = collect_local_sources(targets_info)
        diff_scope = resolve_diff_scope_context(
            local_sources=local_sources,
            scope_mode=request.scope_mode,
            diff_base=request.diff_base,
            non_interactive=True,
        )
        instruction = request.instructions or ""
        if diff_scope.instruction_block:
            instruction = (
                f"{diff_scope.instruction_block}\n\n{instruction}"
                if instruction
                else diff_scope.instruction_block
            )

        scan_config = {
            "scan_id": run_name,
            "targets": targets_info,
            "user_instructions": instruction,
            "run_name": run_name,
            "diff_scope": diff_scope.metadata,
            "seed_threats": request.seed_threats or [],
            "connector_id": connector_id,
            # Persisted so a resume after a control-plane restart can rebuild the
            # root LLMConfig (model resolves from env; these are the scan-shaped bits).
            "scan_mode": request.scan_mode,
            "is_whitebox": bool(local_sources),
        }

        llm_config = LLMConfig(
            scan_mode=request.scan_mode,
            interactive=True,
            is_whitebox=bool(local_sources),
            skills=["root_agent"],
        )

        return self._launch_scan_record(
            run_name=run_name,
            targets_info=targets_info,
            scan_config=scan_config,
            llm_config=llm_config,
            local_sources=local_sources or None,
        )

    def stop_agent(self, scan_id: str, agent_id: str) -> dict[str, Any]:
        with self._lock:
            rec = self._scans.get(scan_id)
        if not rec:
            return {"success": False, "error": "Scan not found or not active"}

        try:
            from penthound.tools.agents_graph.agents_graph_actions import (
                get_scan_graph,
                stop_agent,
            )

            graph = get_scan_graph(scan_id)
            with graph.lock:
                node = graph.nodes.get(agent_id)
                node = dict(node) if node else None
            if not node:
                return {"success": False, "error": f"Agent '{agent_id}' not found"}

            if node.get("parent_id") is None:
                return {
                    "success": False,
                    "error": "Cannot stop the root agent alone. Use Stop scan to end the full run.",
                }

            result = stop_agent(agent_id, scan_id=scan_id)
            if result.get("success"):
                self._publish_event(
                    scan_id,
                    {
                        "type": "agent.stopped",
                        "scan_id": scan_id,
                        "actor": {"agent_id": agent_id},
                        "payload": result,
                    },
                )
            return result
        except ImportError:
            return {"success": False, "error": "Agent graph not available"}

    @staticmethod
    def _request_stop_all_agents(scan_id: str) -> None:
        try:
            from penthound.tools.agents_graph.agents_graph_actions import get_scan_graph
        except ImportError:
            return

        graph = get_scan_graph(scan_id)
        with graph.lock:
            agents = list(graph.instances.values())

        for agent in agents:
            if hasattr(agent, "state"):
                agent.state.request_stop()
            if hasattr(agent, "cancel_current_execution"):
                agent.cancel_current_execution()

    @staticmethod
    def _cleanup_sandbox(scan_id: str) -> None:
        try:
            from penthound.runtime import cleanup_runtime

            cleanup_runtime(scan_id)
        except Exception:  # noqa: BLE001
            logger.debug("Sandbox cleanup failed", exc_info=True)

    def _maybe_finalize_scan_from_event(self, record: ScanRecord, event: dict[str, Any]) -> None:
        event_type = event.get("type")

        # A lost sandbox is fatal to the whole run: no agent can run a tool without
        # it. The graph isolates each agent's failure to its own node/thread, so the
        # top-level run would otherwise hang in "running" forever while the UI also
        # shows the agent "failed" — the split-brain "sandbox lost but still
        # running". Finalize the run to failed here (idempotent, honors a prior
        # stop) so it reaches a terminal state immediately. Intentionally does no
        # blocking sandbox teardown inline — that would stall event delivery; the
        # pod's liveness probe and startup reconciliation reap the sandbox.
        if event_type == "sandbox.lost":
            payload = event.get("payload") or {}
            error = payload.get("error") or ("Sandbox is no longer reachable (tool server down).")
            self._mark_failed(record, error)
            return

        if event_type != "finding.reviewed":
            return
        payload = event.get("payload") or {}
        if not payload.get("scan_completed"):
            return
        self._finalize_scan_completed(record)

    @staticmethod
    def _mark_end_time(record: ScanRecord) -> None:
        """Stamp a terminal end_time exactly once so the UI's elapsed timer stops.

        Without this, end_time stays null for stopped/failed (and in-memory
        completed) scans, so the UI computes elapsed against the current time and
        it keeps growing after the scan is over.
        """
        tracer = record.tracer
        if tracer is None or tracer.run_metadata.get("end_time"):
            return
        ts = datetime.now(UTC).isoformat()
        tracer.end_time = ts
        tracer.run_metadata["end_time"] = ts

    def _try_set_terminal(self, record: ScanRecord, new_status: str) -> bool:
        """Atomically move a *still-active* scan to a terminal status.

        Returns False (leaving status unchanged) if the scan already left the
        active set (stopped/failed/completed/…) or was finalized. This honors a
        user-initiated stop AND makes repeated failures idempotent: with
        sandbox.lost now finalizing the run from the event callback, the worker
        thread may also hit the same fatal error and call _mark_failed again — the
        second call must be a no-op (no duplicate run.failed). The status field is
        read and written by both the worker thread and request handlers, so every
        terminal transition must go through this locked check-and-set.
        """
        with self._lock:
            if record.finalized or not is_scan_active(record.status):
                return False
            record.status = new_status
            return True

    @staticmethod
    def _scan_timeout_seconds() -> int:
        """Optional wall-clock cap per scan (PENTHOUND_SCAN_TIMEOUT, 0/unset = off)."""
        try:
            return max(0, int(Config.get("penthound_scan_timeout") or "0"))
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _max_inmemory_terminal() -> int:
        """How many terminal scan records to retain in memory before evicting."""
        try:
            return max(1, int(Config.get("penthound_max_inmemory_scans") or "50"))
        except (TypeError, ValueError):
            return 50

    def _prune_terminal_records(self) -> None:
        """Cap retained in-memory terminal records so a long-lived server doesn't
        accumulate a Tracer (full tool/chat/finding history) for every scan ever
        run. Evicted records still resolve from disk, exactly like any historical
        run, so this is lossless once the run has been saved."""
        cap = self._max_inmemory_terminal()
        with self._lock:
            terminal = [
                sid
                for sid, r in self._scans.items()
                if not is_scan_active(r.status) and (r.thread is None or not r.thread.is_alive())
            ]
            for sid in terminal[: max(0, len(terminal) - cap)]:
                self._scans.pop(sid, None)

    def reconcile_orphaned_scans(self) -> int:
        """Mark scans left "active" on disk but with no live in-memory record as
        failed (interrupted), and clean up any orphaned sandbox.

        Run once at server startup: a crash/restart kills the daemon scan threads
        but leaves the on-disk status at "running", which would make the
        live-stream WebSocket treat the scan as active and block forever, and the
        scan could never be stopped. Returns the number of scans reconciled.
        """
        runs_dir = Path("penthound_runs")
        if not runs_dir.is_dir():
            return 0

        reconciled = 0
        resumed = 0
        for run_dir in runs_dir.iterdir():
            if not run_dir.is_dir():
                continue
            scan_id = run_dir.name
            with self._lock:
                if scan_id in self._scans:
                    continue
            metadata = load_run_metadata(run_dir)
            if not metadata or not is_scan_active(str(metadata.get("status") or "")):
                continue

            # If resume is enabled and the sandbox survived, rehydrate + continue the
            # scan instead of failing it. Any failure here falls through to the
            # existing mark-failed + sandbox-cleanup path (unchanged behavior).
            if self._try_resume_orphaned_scan(scan_id):
                resumed += 1
                logger.info("Resumed orphaned scan %s from checkpoint", scan_id)
                continue

            metadata["status"] = "failed"
            if not metadata.get("error"):
                metadata["error"] = "Scan interrupted: the server restarted while it was running."
            if not metadata.get("end_time"):
                metadata["end_time"] = datetime.now(UTC).isoformat()
            try:
                (run_dir / "run_metadata.json").write_text(
                    json.dumps(metadata, indent=2, ensure_ascii=False, default=str),
                    encoding="utf-8",
                )
            except OSError:
                logger.warning("Failed to reconcile orphaned scan %s", scan_id, exc_info=True)
                continue

            self._cleanup_sandbox(scan_id)
            reconciled += 1
            logger.info("Reconciled orphaned scan %s -> failed (interrupted)", scan_id)

        if resumed:
            logger.info("Resumed %d orphaned scan(s) from checkpoint", resumed)
        return reconciled

    @staticmethod
    def _resume_enabled() -> bool:
        return os.environ.get("PENTHOUND_RESUME_SCANS", "true").strip().lower() not in (
            "0",
            "false",
            "no",
        )

    def _try_resume_orphaned_scan(self, scan_id: str) -> bool:
        """Resume an interrupted scan iff enabled, checkpointed, and sandbox alive.

        Returns True only if a resume worker was started. Any failure returns False
        so the caller falls back to the mark-failed + sandbox-cleanup path.
        """
        if not self._resume_enabled():
            return False
        try:
            checkpoint = load_checkpoint(scan_id)
            if checkpoint is None:
                return False
            if not has_live_sandbox(scan_id):
                logger.info("Scan %s has a checkpoint but no live sandbox; failing", scan_id)
                return False
            self.resume_scan(scan_id, checkpoint)
            return True
        except Exception:  # noqa: BLE001
            logger.warning("Resume of %s failed; falling back to fail", scan_id, exc_info=True)
            return False

    def resume_scan(self, scan_id: str, checkpoint: dict[str, Any]) -> ScanRecord | None:
        """Rehydrate an interrupted scan's agent graph + tracer and restart its
        worker threads, continuing each non-terminal agent's loop from the
        checkpoint instead of failing the scan."""
        from penthound.tools.agents_graph.agents_graph_actions import get_scan_graph
        from penthound.tools.context import set_current_scan_id

        with self._lock:
            if scan_id in self._scans:
                return self._scans[scan_id]

        run_dir = get_run_dir(scan_id)
        metadata = load_run_metadata(run_dir) if run_dir else None
        scan_config = (metadata or {}).get("scan_config") or {}

        # Reconstruct + register the tracer and rewire the event bus, mirroring
        # _launch_scan_record so live streaming + findings + finalization work.
        tracer = Tracer(scan_id)
        tracer.set_scan_config(scan_config)
        if run_dir:
            try:
                tracer.agents = load_agents_snapshot(run_dir).get("agents", {}) or {}
                tracer.vulnerability_reports = load_findings(run_dir)
            except Exception:  # noqa: BLE001
                logger.debug("Failed to rehydrate tracer artifacts for %s", scan_id, exc_info=True)

        record = ScanRecord(
            scan_id=scan_id,
            run_name=scan_id,
            status="running",
            targets_info=scan_config.get("targets", []),
            tracer=tracer,
        )

        def on_event(event: dict[str, Any]) -> None:
            self._publish_event(scan_id, event)
            self._maybe_finalize_scan_from_event(record, event)

        tracer.event_callback = on_event
        tracer.vulnerability_found_callback = lambda report: on_event(
            {
                "type": "finding.created",
                "scan_id": scan_id,
                "timestamp": datetime.now(UTC).isoformat(),
                "payload": {"report": report},
            }
        )
        register_tracer(scan_id, tracer)

        # Rebuild the in-memory agent graph from the checkpoint (states are the
        # source of truth; instances/threads are rebuilt by the resume worker).
        set_current_scan_id(scan_id)
        graph = get_scan_graph(scan_id)
        with graph.lock:
            graph.clear()
            graph.root_agent_id = checkpoint.get("root_agent_id")
            graph.nodes = checkpoint.get("nodes") or {}
            graph.edges = checkpoint.get("edges") or []
            graph.messages = checkpoint.get("messages") or {}
            graph.completed_llm_totals.update(checkpoint.get("completed_llm_totals") or {})
            graph.states = {
                aid: AgentState(**sd) for aid, sd in (checkpoint.get("states") or {}).items()
            }

        # Flip the on-disk status back to running (drop the interrupted end/error).
        if run_dir and metadata is not None:
            metadata["status"] = "running"
            metadata.pop("end_time", None)
            metadata.pop("error", None)
            try:
                (run_dir / "run_metadata.json").write_text(
                    json.dumps(metadata, indent=2, ensure_ascii=False, default=str),
                    encoding="utf-8",
                )
            except OSError:
                logger.debug("Failed to rewrite metadata on resume for %s", scan_id, exc_info=True)

        thread = threading.Thread(
            target=self._run_resume_thread,
            args=(record, scan_config),
            name=f"penthound-resume-{scan_id}",
            daemon=True,
        )
        record.thread = thread
        with self._lock:
            if scan_id in self._scans:  # lost a race — another resume won
                return self._scans[scan_id]
            self._scans[scan_id] = record
        thread.start()
        return record

    def _run_resume_thread(self, record: ScanRecord, scan_config: dict[str, Any]) -> None:
        from penthound.tools.agents_graph.agents_graph_actions import (
            _run_resumed_agent_in_thread,
            get_scan_graph,
        )
        from penthound.tools.context import set_current_scan_id

        set_current_scan_id(record.scan_id)
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        # Every resumed agent shares the scan's LLM config; the model resolves from
        # env, scan_mode/is_whitebox come from the persisted scan_config. Per-subagent
        # skill scoping is not restored (known limitation) — the conversation history
        # already reflects prior tool use.
        llm_config = LLMConfig(
            scan_mode=str(scan_config.get("scan_mode") or "deep"),
            interactive=True,
            is_whitebox=bool(scan_config.get("is_whitebox")),
            skills=["root_agent"],
        )
        terminal = {"completed", "finished", "failed", "error", "stopped"}
        try:
            graph = get_scan_graph(record.scan_id)
            with graph.lock:
                root_id = graph.root_agent_id
                states = dict(graph.states)
                nodes = {aid: dict(n) for aid, n in graph.nodes.items()}

            # Build all non-terminal agents first, register them, THEN start threads,
            # so a resumed agent never messages a sibling that isn't registered yet.
            agents: dict[str, tuple[Any, Any]] = {}
            for aid, state in states.items():
                status = str((nodes.get(aid) or {}).get("status") or "")
                if status in terminal:
                    continue
                agent = PenthoundAgent({"llm_config": llm_config, "state": state})
                agents[aid] = (agent, state)

            with graph.lock:
                for aid, (agent, state) in agents.items():
                    graph.instances[aid] = agent
                    graph.states[aid] = state
                    # Restore the checkpointed node (BaseAgent.__init__ re-added it as
                    # "running" with a fresh start) so status/result/timestamps survive.
                    if aid in nodes:
                        graph.nodes[aid] = nodes[aid]
                # Rebuilding agents re-appends delegation edges via _add_to_agents_graph
                # on top of the checkpoint's edges; dedupe so the graph has no duplicates.
                seen_edges: set[tuple[Any, ...]] = set()
                deduped: list[dict[str, Any]] = []
                for e in graph.edges:
                    key = (e.get("from"), e.get("to"), e.get("type"), e.get("message_id"))
                    if key in seen_edges:
                        continue
                    seen_edges.add(key)
                    deduped.append(e)
                graph.edges = deduped

            if root_id not in agents:
                # Root already terminal but was left active on disk — nothing to
                # continue; finalize so the scan settles rather than hanging.
                self._finalize_scan_completed(record)
                return

            # Sub-agents run in their own threads (mirroring create_agent); the root
            # runs in this thread so its completion finalizes the scan.
            for aid, (agent, state) in agents.items():
                if aid == root_id:
                    continue
                sub_thread = threading.Thread(
                    target=_run_resumed_agent_in_thread,
                    args=(agent, state),
                    name=f"penthound-resume-agent-{aid}",
                    daemon=True,
                )
                sub_thread.start()
                with graph.lock:
                    graph.running_agents[aid] = sub_thread

            root_agent, root_state = agents[root_id]
            loop.run_until_complete(root_agent.agent_loop(root_state.task, resume=True))
            self._finalize_scan_completed(record)
        except Exception as e:
            logger.exception("Resume failed for scan %s", record.scan_id)
            self._mark_failed(record, f"Resume failed: {e}")
        finally:
            try:
                self._finalize_scan_thread(record)
            finally:
                loop.close()
                self._prune_terminal_records()

    def _finalize_scan_completed(self, record: ScanRecord) -> None:
        """Idempotent: mark scan completed, emit run.completed, destroy sandbox.

        Only completes a *still-active* scan. If the run already reached a terminal
        state — user stop, or a failure (e.g. sandbox.lost finalized from the event
        callback while this worker thread was still unwinding) — this is a no-op, so
        a late normal-completion can't emit run.completed on top of run.failed."""
        with self._lock:
            if record.finalized or not is_scan_active(record.status):
                return
            record.finalized = True
            record.status = "completed"
            self._mark_end_time(record)
            scan_id = record.scan_id

        self._publish_event(
            scan_id,
            {
                "type": "run.completed",
                "scan_id": scan_id,
                "payload": {"status": "completed"},
            },
        )
        self._cleanup_sandbox(scan_id)

    def _mark_failed(self, record: ScanRecord, error: str) -> None:
        """Transition a scan to failed (honoring a prior stop) and emit run.failed."""
        if not self._try_set_terminal(record, "failed"):
            return
        record.error = error
        if record.tracer:
            record.tracer.run_metadata["status"] = "failed"
            record.tracer.run_metadata["error"] = error
        self._mark_end_time(record)
        self._publish_event(
            record.scan_id,
            {"type": "run.failed", "scan_id": record.scan_id, "payload": {"error": error}},
        )

    def stop_scan(self, scan_id: str) -> bool:
        with self._lock:
            rec = self._scans.get(scan_id)
        if not rec:
            return False

        with self._lock:
            rec.status = "stopped"
            if rec.tracer:
                rec.tracer.run_metadata["status"] = "stopped"
            self._mark_end_time(rec)

        self._request_stop_all_agents(scan_id)
        self._cleanup_sandbox(scan_id)
        # The authoritative DefectDojo push + run-data save is deferred to the
        # scan worker thread's finally block. Doing it here would race the
        # still-running worker, which mutates the same Tracer (vulnerability
        # reports, run_metadata) and rewrites the same artifact files —
        # risking "changed size during iteration" and torn JSON/CSV.
        self._publish_event(scan_id, {"type": "run.stopped", "scan_id": scan_id})
        return True

    @staticmethod
    def _validate_scan_id(scan_id: str) -> None:
        if (
            not scan_id
            or scan_id in (".", "..")
            or "/" in scan_id
            or "\\" in scan_id
            or ".." in scan_id
        ):
            raise ValueError("Invalid scan id")

    def delete_scan(self, scan_id: str) -> bool:
        """Delete a terminal scan and its on-disk artifacts."""
        self._validate_scan_id(scan_id)

        with self._lock:
            rec = self._scans.get(scan_id)
            if rec and is_scan_active(rec.status):
                raise ScanActiveError("Stop the scan before deleting")
            in_memory = rec is not None

        run_dir = get_run_dir(scan_id)
        if not run_dir and not in_memory:
            return False

        if run_dir:
            shutil.rmtree(run_dir)

        with self._lock:
            self._scans.pop(scan_id, None)

        logger.info("Deleted scan: %s", scan_id)
        return True

    def _run_scan_thread(
        self,
        agent_config: dict[str, Any],
        scan_config: dict[str, Any],
        record: ScanRecord,
    ) -> None:
        from penthound.tools.context import set_current_scan_id

        set_current_scan_id(record.scan_id)

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        with self._lock:
            if record.status != "stopped":
                record.status = "running"
        self._publish_event(record.scan_id, {"type": "run.started", "scan_id": record.scan_id})

        # Persist run_metadata.json now (status=running + scan_config), not just at
        # finalize — otherwise a scan killed mid-run leaves nothing on disk for
        # startup reconciliation/resume to act on.
        if record.tracer is not None:
            record.tracer.persist_running_metadata()

        timeout_s = self._scan_timeout_seconds()
        try:
            agent = PenthoundAgent(agent_config)
            coro = agent.execute_scan(scan_config)
            if timeout_s > 0:
                loop.run_until_complete(asyncio.wait_for(coro, timeout=timeout_s))
            else:
                loop.run_until_complete(coro)
            # _finalize_scan_completed does its own locked check-and-set; it is a
            # no-op if a stop landed during execute_scan, so the stop is honored.
            self._finalize_scan_completed(record)
        except TimeoutError:
            logger.warning("Scan exceeded time limit (%ss): %s", timeout_s, record.scan_id)
            self._request_stop_all_agents(record.scan_id)
            self._mark_failed(record, f"Scan exceeded time limit ({timeout_s}s)")
        except Exception as e:
            logger.exception("Scan failed: %s", record.scan_id)
            self._mark_failed(record, str(e))
        finally:
            try:
                self._finalize_scan_thread(record)
            finally:
                loop.close()
                self._prune_terminal_records()

    def _finalize_scan_thread(self, record: ScanRecord) -> None:
        """Persist final run data and tear down per-scan resources.

        Runs in the worker thread's finally block, so it is the single writer of
        the run artifacts for stopped/failed/completed scans (stop_scan and the
        request handlers deliberately defer the flush here to avoid racing the
        worker's Tracer mutations)."""
        with self._lock:
            final_status = record.status
        try:
            from penthound.integrations.defectdojo import try_push_scan_batch

            if final_status in ("stopped", "failed", "completed") and record.tracer:
                record.tracer.run_metadata["status"] = final_status
                if record.error:
                    record.tracer.run_metadata["error"] = record.error
                try_push_scan_batch(record.tracer)
                record.tracer.save_run_data(mark_complete=final_status == "completed")
        except Exception:  # noqa: BLE001
            logger.debug("DefectDojo finalize in scan thread failed", exc_info=True)
        if final_status == "completed":
            self._finalize_scan_completed(record)
        elif final_status in ("failed", "stopped") and not record.finalized:
            self._cleanup_sandbox(record.scan_id)
        try:
            from penthound.tools.agents_graph.agents_graph_actions import drop_graph

            drop_graph(record.scan_id)
        except ImportError:
            logger.debug("Agent graph drop on scan end skipped", exc_info=True)
        unregister_tracer(record.scan_id)

    @staticmethod
    def _runtime_backend() -> str:
        return Config.get("penthound_runtime_backend") or "docker"

    @staticmethod
    def _validate_prerequisites() -> None:
        if not Config.get("penthound_llm"):
            raise RuntimeError("PENTHOUND_LLM environment variable is required")

        backend = ScanManager._runtime_backend()
        if backend == "kubernetes":
            from penthound.runtime.kubernetes_runtime import KubernetesRuntime

            try:
                KubernetesRuntime.verify_available()
            except Exception as e:
                raise RuntimeError(f"Kubernetes runtime unavailable: {e}") from e
            if not Config.get("penthound_image"):
                raise RuntimeError("PENTHOUND_IMAGE must be set for Kubernetes sandbox Pods")
            return

        if shutil.which("docker") is None:
            raise RuntimeError("Docker is not installed or not in PATH")

    @staticmethod
    def _ensure_runtime_ready() -> None:
        if ScanManager._runtime_backend() == "kubernetes":
            return

        client = check_docker_connection()
        image = Config.get("penthound_image")
        if not image:
            raise RuntimeError("PENTHOUND_IMAGE must be set for Docker sandbox scans")
        if image_exists(client, image):  # type: ignore[arg-type]
            return

        repository = image.split(":", 1)[0]
        if "/" not in repository:
            raise RuntimeError(
                f"Sandbox image '{image}' is not available locally. "
                "This image is built from the repo, not pulled from a registry. "
                "From the project root, run: make sandbox-build"
            )

        try:
            client.api.pull(image, stream=False)
        except DockerException as e:
            raise RuntimeError(f"Failed to pull sandbox image {image}: {e}") from e

    @staticmethod
    async def warm_up_llm() -> None:
        model_name, api_key, api_base = resolve_llm_config()
        litellm_model, _ = resolve_penthound_model(model_name)
        litellm_model = litellm_model or model_name
        completion_kwargs: dict[str, Any] = {
            "model": litellm_model,
            "messages": [
                {"role": "system", "content": "You are a helpful assistant."},
                {"role": "user", "content": "Reply with just 'OK'."},
            ],
            "timeout": int(Config.get("llm_timeout") or "300"),
        }
        if api_key:
            completion_kwargs["api_key"] = api_key
        if api_base:
            completion_kwargs["api_base"] = api_base
        response = litellm.completion(**completion_kwargs)
        validate_llm_response(response)

    def _record_to_summary(self, scan_id: str, rec: ScanRecord) -> dict[str, Any]:
        finding_count = 0
        start_time = None
        end_time = None
        if rec.tracer:
            finding_count = len(rec.tracer.vulnerability_reports)
            start_time = rec.tracer.start_time
            end_time = rec.tracer.run_metadata.get("end_time")
        status = rec.status
        if (
            status == "running"
            and rec.tracer
            and (rec.tracer.scan_results or {}).get("scan_completed")
        ):
            status = "completed"
        summary: dict[str, Any] = {
            "id": scan_id,
            "run_name": rec.run_name,
            "status": status,
            "start_time": start_time,
            "end_time": end_time,
            "finding_count": finding_count,
            "error": rec.error,
        }
        if rec.tracer:
            metadata = rec.tracer.run_metadata
            scan_config = rec.tracer.scan_config or {}
            parent_run_id = metadata.get("parent_run_id") or scan_config.get("parent_run_id")
            is_rerun = bool(metadata.get("rerun") or scan_config.get("rerun"))
            if parent_run_id:
                summary["parent_run_id"] = str(parent_run_id)
            if is_rerun:
                summary["rerun"] = True
                prior_count = len(rec.tracer.prior_findings_snapshot)
                validated_count = len(rec.tracer.prior_validations)
                if prior_count:
                    summary["prior_finding_count"] = prior_count
                    summary["prior_validated_count"] = validated_count
        return summary

    def _record_to_detail(self, scan_id: str, rec: ScanRecord) -> dict[str, Any]:
        detail = self._record_to_summary(scan_id, rec)
        if rec.tracer:
            detail["scan_config"] = rec.tracer.scan_config
            detail["scan_results"] = rec.tracer.scan_results
            detail["stats"] = rec.tracer.get_total_llm_stats()
            dd_errors = rec.tracer.run_metadata.get("defectdojo_errors")
            if dd_errors:
                detail["defectdojo_errors"] = dd_errors
        return detail

    @staticmethod
    def _summary_from_disk(run_name: str, run_dir: Path, detailed: bool = False) -> dict[str, Any]:
        return load_run_summary(run_dir, detailed=detailed)


scan_manager = ScanManager()
