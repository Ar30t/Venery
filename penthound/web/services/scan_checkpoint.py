"""Durable checkpoint of a scan's in-memory agent graph, for resume-after-restart.

Scans run in an in-memory worker thread (agent conversation + multi-agent graph).
If the control-plane process/pod restarts, that state is lost. We periodically
snapshot the *serializable* slice of the ``ScanGraph`` to
``penthound_runs/<scan_id>/agent_checkpoint.json`` so a restart can rehydrate the
graph and resume the scan (see ``scan_manager.resume_scan``) instead of failing it.

Design notes:
- Only the serializable slice is written: ``states`` (full ``AgentState`` dumps,
  the source of truth for resume), ``nodes``/``edges``/``messages`` (structure +
  inter-agent queues), ``completed_llm_totals`` and ``root_agent_id``. The
  transient ``instances``/``running_agents``/``lock`` are rebuilt on resume.
- Writes are atomic (tmp file + ``os.replace``) so a crash mid-write never leaves
  a torn file under the real name — the previous good checkpoint stays intact.
- Per-iteration writes are throttled; structural/terminal changes force a write.
- Nothing here may raise into the agent loop: a checkpoint failure is logged and
  swallowed. Losing a checkpoint only costs resumability, never the running scan.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)

CHECKPOINT_FILENAME = "agent_checkpoint.json"
CHECKPOINT_VERSION = 1

# penthound_runs is resolved relative to cwd (the PVC mount in the deployed pod),
# matching run_loader / tracer / scan_manager._publish_event.
_RUNS_DIR = Path("penthound_runs")


def _min_interval_s() -> float:
    try:
        return float(os.environ.get("PENTHOUND_CHECKPOINT_MIN_INTERVAL_S", "10"))
    except ValueError:
        return 10.0


def _checkpoint_path(scan_id: str) -> Path:
    return _RUNS_DIR / scan_id / CHECKPOINT_FILENAME


def _serializable_slice(graph: Any, scan_id: str) -> dict[str, Any]:
    """Snapshot the JSON-serializable slice of a ScanGraph. Call under graph.lock."""
    return {
        "version": CHECKPOINT_VERSION,
        "scan_id": scan_id,
        "saved_at": datetime.now(UTC).isoformat(),
        "root_agent_id": graph.root_agent_id,
        "nodes": copy.deepcopy(graph.nodes),
        "edges": copy.deepcopy(graph.edges),
        "messages": copy.deepcopy(graph.messages),
        # states are the source of truth for resume — full AgentState dumps.
        "states": {aid: st.model_dump(mode="json") for aid, st in graph.states.items()},
        "completed_llm_totals": dict(graph.completed_llm_totals),
    }


def _write_atomic(scan_id: str, snapshot: dict[str, Any]) -> None:
    run_dir = _RUNS_DIR / scan_id
    try:
        run_dir.mkdir(parents=True, exist_ok=True)
        # Serialize first so a serialization error never touches the file.
        payload = json.dumps(snapshot, ensure_ascii=False, default=str)
        tmp = run_dir / f".{CHECKPOINT_FILENAME}.tmp"
        tmp.write_text(payload, encoding="utf-8")
        # os.replace is the explicit atomic-rename primitive (and the seam the
        # atomic-write test patches); Path.replace would obscure both.
        os.replace(tmp, run_dir / CHECKPOINT_FILENAME)  # noqa: PTH105
    except Exception:  # noqa: BLE001
        logger.debug("Failed to write scan checkpoint for %s", scan_id, exc_info=True)


def write_checkpoint(scan_id: str, graph: Any) -> None:
    """Snapshot the graph under its lock, then write atomically outside the lock."""
    if not scan_id:
        return
    try:
        with graph.lock:
            snapshot = _serializable_slice(graph, scan_id)
    except Exception:  # noqa: BLE001
        logger.debug("Failed to snapshot scan graph for %s", scan_id, exc_info=True)
        return
    _write_atomic(scan_id, snapshot)


def maybe_checkpoint(scan_id: str | None, force: bool = False) -> None:
    """Checkpoint the scan's graph, throttled unless ``force``.

    Called from agent-loop seams. ``force`` is used for rare structural/terminal
    changes; the hot per-iteration path is time-throttled to bound write volume.
    """
    if not scan_id:
        return
    # Lazy import: this module is imported by the agent layer's hot path; importing
    # agents_graph at module top would risk an import cycle.
    from penthound.tools.agents_graph.agents_graph_actions import get_scan_graph  # noqa: PLC0415

    graph = get_scan_graph(scan_id)
    now = time.monotonic()
    try:
        with graph.lock:
            if not force and (now - graph._last_checkpoint_at) < _min_interval_s():
                graph._checkpoint_dirty = True  # unsaved changes pending
                return
            graph._last_checkpoint_at = now
            graph._checkpoint_dirty = False
            snapshot = _serializable_slice(graph, scan_id)
    except Exception:  # noqa: BLE001
        logger.debug("Failed to snapshot scan graph for %s", scan_id, exc_info=True)
        return
    _write_atomic(scan_id, snapshot)


def load_checkpoint(scan_id: str) -> dict[str, Any] | None:
    """Load and validate a checkpoint. Returns None if missing/corrupt/incompatible."""
    path = _checkpoint_path(scan_id)
    try:
        if not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        logger.warning("Corrupt/unreadable checkpoint for %s; ignoring", scan_id, exc_info=True)
        return None
    if not isinstance(data, dict):
        return None
    if data.get("version") != CHECKPOINT_VERSION:
        logger.warning(
            "Checkpoint version mismatch for %s (%s != %s); ignoring",
            scan_id,
            data.get("version"),
            CHECKPOINT_VERSION,
        )
        return None
    # A resumable checkpoint must carry the per-agent states and a root.
    states = data.get("states")
    if not isinstance(states, dict) or not states or not data.get("root_agent_id"):
        return None
    return data
