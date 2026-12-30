"""Resume-after-restart: checkpoint durability + reconcile resume/fail decision.

Covers the C1 feature — a scan interrupted by a control-plane restart resumes
(rehydrate agent graph + reattach sandbox) when its sandbox survived, and still
fails cleanly otherwise. See web/services/scan_checkpoint.py and
scan_manager.{reconcile_orphaned_scans,resume_scan}.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from penthound.agents.state import AgentState
from penthound.tools.agents_graph.agents_graph_actions import ScanGraph, get_scan_graph
from penthound.web.services import scan_checkpoint as cp


# Minimal valid checkpoint for reconcile-decision tests (resume_scan is stubbed).
_FAKE_CKPT = {"root_agent_id": "a", "states": {"a": {}}}


def _graph_with_agents(scan_id: str) -> ScanGraph:
    g = ScanGraph(scan_id=scan_id)
    root = AgentState(
        agent_id="agent_root",
        agent_name="Root",
        scan_id=scan_id,
        task="scan it",
        messages=[{"role": "user", "content": "scan it"}],
        sandbox_id="pod-1",
        sandbox_token="tok-1",
    )
    sub = AgentState(
        agent_id="agent_sub",
        agent_name="Sub",
        parent_id="agent_root",
        scan_id=scan_id,
        task="subtask",
        messages=[{"role": "user", "content": "subtask"}],
        iteration=4,
    )
    g.states = {"agent_root": root, "agent_sub": sub}
    g.nodes = {
        "agent_root": {"id": "agent_root", "status": "running", "parent_id": None},
        "agent_sub": {"id": "agent_sub", "status": "running", "parent_id": "agent_root"},
    }
    g.edges = [{"from": "agent_root", "to": "agent_sub", "type": "delegation"}]
    g.messages = {"agent_root": [], "agent_sub": [{"from": "user", "content": "hi"}]}
    g.root_agent_id = "agent_root"
    return g


# --------------------------------------------------------------------------- #
# Checkpoint durability
# --------------------------------------------------------------------------- #


def test_checkpoint_round_trip_rehydrates_states() -> None:
    Path("penthound_runs/s1").mkdir(parents=True)
    cp.write_checkpoint("s1", _graph_with_agents("s1"))

    loaded = cp.load_checkpoint("s1")
    assert loaded is not None
    assert loaded["root_agent_id"] == "agent_root"
    assert set(loaded["states"]) == {"agent_root", "agent_sub"}

    root = AgentState(**loaded["states"]["agent_root"])
    assert root.messages == [{"role": "user", "content": "scan it"}]
    assert root.sandbox_id == "pod-1"
    assert root.sandbox_token == "tok-1"  # noqa: S105
    sub = AgentState(**loaded["states"]["agent_sub"])
    assert sub.iteration == 4
    assert sub.parent_id == "agent_root"
    # _wake_event is transient but must be reconstructed fresh and usable.
    assert sub._wake_event is not None


def test_load_checkpoint_rejects_corrupt_and_incompatible() -> None:
    d = Path("penthound_runs/bad")
    d.mkdir(parents=True)
    path = d / cp.CHECKPOINT_FILENAME

    assert cp.load_checkpoint("bad") is None  # missing

    path.write_text("{not json", encoding="utf-8")
    assert cp.load_checkpoint("bad") is None  # corrupt

    path.write_text(json.dumps({"version": 999, "states": {"a": {}}, "root_agent_id": "a"}))
    assert cp.load_checkpoint("bad") is None  # version mismatch

    path.write_text(
        json.dumps({"version": cp.CHECKPOINT_VERSION, "states": {}, "root_agent_id": "a"})
    )
    assert cp.load_checkpoint("bad") is None  # no states

    path.write_text(json.dumps({"version": cp.CHECKPOINT_VERSION, "states": {"a": {}}}))
    assert cp.load_checkpoint("bad") is None  # no root


def test_atomic_write_leaves_prior_checkpoint_intact_on_failure(monkeypatch) -> None:
    Path("penthound_runs/s2").mkdir(parents=True)
    cp.write_checkpoint("s2", _graph_with_agents("s2"))
    good = cp.load_checkpoint("s2")
    assert good is not None

    # A crash during os.replace must not corrupt the existing checkpoint.
    monkeypatch.setattr(cp.os, "replace", lambda *a, **k: (_ for _ in ()).throw(OSError("boom")))
    cp.write_checkpoint("s2", _graph_with_agents("s2"))  # swallowed
    assert cp.load_checkpoint("s2") == good  # unchanged


def test_maybe_checkpoint_throttles_but_force_always_writes(monkeypatch) -> None:
    writes: list[str] = []
    monkeypatch.setattr(cp, "_write_atomic", lambda sid, snap: writes.append(sid))
    monkeypatch.setenv("PENTHOUND_CHECKPOINT_MIN_INTERVAL_S", "1000")

    scan_id = "throttle"
    graph = get_scan_graph(scan_id)
    graph.states = {}
    graph._last_checkpoint_at = time.monotonic()  # just checkpointed

    cp.maybe_checkpoint(scan_id)  # within interval → skipped
    assert writes == []
    cp.maybe_checkpoint(scan_id, force=True)  # forced → written
    assert writes == [scan_id]


# --------------------------------------------------------------------------- #
# Interrupted in-flight tool call injection
# --------------------------------------------------------------------------- #


def _inject(state: AgentState) -> None:
    from penthound.agents.base_agent import BaseAgent

    BaseAgent._inject_interrupted_tool_observation(SimpleNamespace(state=state))


def test_interrupted_tool_injected_for_active_bare_assistant_turn() -> None:
    state = AgentState(
        messages=[{"role": "assistant", "content": "<function=run><parameter=cmd>id</parameter>"}],
        waiting_for_input=False,
    )
    _inject(state)
    assert state.messages[-1]["role"] == "user"
    assert state.messages[-1]["content"].startswith("Tool Results:")
    assert "interrupted" in state.messages[-1]["content"].lower()


def test_no_injection_when_waiting_or_balanced() -> None:
    # Cleanly parked (waiting) — last assistant turn is narration, not a tool call.
    waiting = AgentState(
        messages=[{"role": "assistant", "content": "Analyzing the auth flow."}],
        waiting_for_input=True,
    )
    _inject(waiting)
    assert len(waiting.messages) == 1

    # Balanced — the tool result was already recorded.
    balanced = AgentState(
        messages=[
            {"role": "assistant", "content": "<function=run>...</function>"},
            {"role": "user", "content": "Tool Results:\n\n<tool_result>ok</tool_result>"},
        ],
        waiting_for_input=False,
    )
    _inject(balanced)
    assert len(balanced.messages) == 2


# --------------------------------------------------------------------------- #
# Reconcile decision matrix: live sandbox → resume, else → fail (unchanged)
# --------------------------------------------------------------------------- #


def _orphan_running(scan_id: str) -> Path:
    d = Path("penthound_runs") / scan_id
    d.mkdir(parents=True)
    (d / "run_metadata.json").write_text(
        json.dumps({"run_id": scan_id, "status": "running"}), encoding="utf-8"
    )
    return d


def _mgr(monkeypatch):
    from penthound.web.services.scan_manager import ScanManager

    mgr = ScanManager()
    monkeypatch.setattr(mgr, "_cleanup_sandbox", lambda sid: cleaned.append(sid))
    return mgr


cleaned: list[str] = []


@pytest.fixture(autouse=True)
def _reset_cleaned():
    cleaned.clear()


def test_reconcile_resumes_when_checkpoint_and_live_sandbox(monkeypatch) -> None:
    from penthound.web.services import scan_manager as smmod

    d = _orphan_running("resumable")
    resumed_calls: list[str] = []
    mgr = _mgr(monkeypatch)
    monkeypatch.setattr(smmod, "load_checkpoint", lambda sid: dict(_FAKE_CKPT))
    monkeypatch.setattr(smmod, "has_live_sandbox", lambda sid: True)
    monkeypatch.setattr(mgr, "resume_scan", lambda sid, ck: resumed_calls.append(sid))

    # Resumed scans are NOT counted as reconciled(failed) and NOT cleaned up.
    assert mgr.reconcile_orphaned_scans() == 0
    assert resumed_calls == ["resumable"]
    assert cleaned == []
    assert json.loads((d / "run_metadata.json").read_text())["status"] == "running"


def test_reconcile_fails_when_checkpoint_but_dead_sandbox(monkeypatch) -> None:
    from penthound.web.services import scan_manager as smmod

    d = _orphan_running("dead-sbx")
    mgr = _mgr(monkeypatch)
    monkeypatch.setattr(smmod, "load_checkpoint", lambda sid: dict(_FAKE_CKPT))
    monkeypatch.setattr(smmod, "has_live_sandbox", lambda sid: False)

    assert mgr.reconcile_orphaned_scans() == 1
    assert json.loads((d / "run_metadata.json").read_text())["status"] == "failed"
    assert cleaned == ["dead-sbx"]


def test_reconcile_fails_when_no_checkpoint(monkeypatch) -> None:
    from penthound.web.services import scan_manager as smmod

    d = _orphan_running("no-ckpt")
    mgr = _mgr(monkeypatch)
    monkeypatch.setattr(smmod, "load_checkpoint", lambda sid: None)
    monkeypatch.setattr(smmod, "has_live_sandbox", lambda sid: True)  # irrelevant

    assert mgr.reconcile_orphaned_scans() == 1
    assert json.loads((d / "run_metadata.json").read_text())["status"] == "failed"
    assert cleaned == ["no-ckpt"]


def test_reconcile_falls_back_to_fail_when_resume_raises(monkeypatch) -> None:
    from penthound.web.services import scan_manager as smmod

    d = _orphan_running("boom")
    mgr = _mgr(monkeypatch)
    monkeypatch.setattr(smmod, "load_checkpoint", lambda sid: dict(_FAKE_CKPT))
    monkeypatch.setattr(smmod, "has_live_sandbox", lambda sid: True)

    def _raise(sid, ck):
        raise RuntimeError("rehydrate failed")

    monkeypatch.setattr(mgr, "resume_scan", _raise)
    assert mgr.reconcile_orphaned_scans() == 1
    assert json.loads((d / "run_metadata.json").read_text())["status"] == "failed"
    assert cleaned == ["boom"]


def test_reconcile_skips_resume_when_flag_disabled(monkeypatch) -> None:
    from penthound.web.services import scan_manager as smmod

    d = _orphan_running("flag-off")
    mgr = _mgr(monkeypatch)
    monkeypatch.setenv("PENTHOUND_RESUME_SCANS", "false")
    called: list[str] = []
    monkeypatch.setattr(
        smmod, "load_checkpoint", lambda sid: called.append(sid) or dict(_FAKE_CKPT)
    )
    monkeypatch.setattr(smmod, "has_live_sandbox", lambda sid: True)

    assert mgr.reconcile_orphaned_scans() == 1
    assert called == []  # flag short-circuits before any checkpoint load
    assert json.loads((d / "run_metadata.json").read_text())["status"] == "failed"


# --------------------------------------------------------------------------- #
# resume_scan rehydration (worker thread stubbed out)
# --------------------------------------------------------------------------- #


def test_resume_scan_rehydrates_graph_and_registers_tracer(monkeypatch) -> None:
    from penthound.telemetry.tracer import get_tracer
    from penthound.web.services.scan_manager import ScanManager

    scan_id = "rehydrate"
    d = _orphan_running(scan_id)
    (d / "run_metadata.json").write_text(
        json.dumps({"run_id": scan_id, "status": "running", "scan_config": {"scan_id": scan_id}}),
        encoding="utf-8",
    )
    cp.write_checkpoint(scan_id, _graph_with_agents(scan_id))
    checkpoint = cp.load_checkpoint(scan_id)

    mgr = ScanManager()
    started: list[str] = []
    # Don't actually run agents — just verify the rehydration side effects.
    monkeypatch.setattr(
        mgr, "_run_resume_thread", lambda record, cfg: started.append(record.scan_id)
    )

    record = mgr.resume_scan(scan_id, checkpoint)
    assert record is not None
    assert record.status == "running"
    assert scan_id in mgr._scans
    assert get_tracer(scan_id) is not None

    graph = get_scan_graph(scan_id)
    assert graph.root_agent_id == "agent_root"
    assert set(graph.states) == {"agent_root", "agent_sub"}
    assert isinstance(graph.states["agent_root"], AgentState)
    assert graph.states["agent_sub"].iteration == 4
    # on-disk status flipped back to running (interrupted end/error dropped)
    meta = json.loads((d / "run_metadata.json").read_text())
    assert meta["status"] == "running"
    assert "error" not in meta


# --------------------------------------------------------------------------- #
# Runtime liveness probe (Docker path, client mocked)
# --------------------------------------------------------------------------- #


def test_docker_has_live_sandbox(monkeypatch) -> None:
    import penthound.runtime.docker_runtime as dr

    class _FakeContainers:
        def __init__(self, statuses):
            self._statuses = statuses

        def list(self, all=False, filters=None):  # noqa: A002
            return [SimpleNamespace(status=s) for s in self._statuses]

    class _FakeClient:
        def __init__(self, statuses):
            self.containers = _FakeContainers(statuses)

        def close(self):
            pass

    monkeypatch.setattr(dr.docker, "from_env", lambda **k: _FakeClient(["running"]))
    assert dr.DockerRuntime.has_live_sandbox("s") is True

    monkeypatch.setattr(dr.docker, "from_env", lambda **k: _FakeClient(["exited"]))
    assert dr.DockerRuntime.has_live_sandbox("s") is False

    monkeypatch.setattr(dr.docker, "from_env", lambda **k: _FakeClient([]))
    assert dr.DockerRuntime.has_live_sandbox("s") is False
