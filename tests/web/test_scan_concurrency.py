"""Concurrency and robustness regressions for the scan web layer.

Covers the cross-thread event-bus marshalling, locked terminal-status
transitions, the deferred stop flush, startup reconciliation of orphaned scans,
in-memory record eviction, and the WebSocket subscribe-then-recheck race.
"""

from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path

from fastapi.testclient import TestClient


# --------------------------------------------------------------------------- #
# Event bus: publish() from a worker thread must reach a loop-bound consumer.
# --------------------------------------------------------------------------- #


def test_event_bus_publish_from_thread_delivers_to_loop() -> None:
    from penthound.web.services.events import ScanEventBus

    bus = ScanEventBus()
    received: list[dict] = []

    async def consumer() -> None:
        bus.set_loop(asyncio.get_running_loop())
        queue = await bus.subscribe("scan-x")
        # Publish from a *different* thread, exactly like the scan worker does.
        worker = threading.Thread(
            target=bus.publish, args=("scan-x", {"type": "run.started"})
        )
        worker.start()
        worker.join()
        # If publish failed to marshal onto this loop (the original bug), the
        # selector would never wake and this wait_for would time out.
        event = await asyncio.wait_for(queue.get(), timeout=2.0)
        received.append(event)
        await bus.unsubscribe("scan-x", queue)

    asyncio.run(consumer())
    assert received == [{"type": "run.started"}]


def test_event_bus_publish_without_loop_falls_back_to_direct_enqueue() -> None:
    from penthound.web.services.events import ScanEventBus

    async def run() -> dict:
        bus = ScanEventBus()  # no loop bound
        queue = await bus.subscribe("s")
        bus.publish("s", {"type": "x"})
        return queue.get_nowait()

    assert asyncio.run(run())["type"] == "x"


def test_event_bus_publish_drops_oldest_when_full() -> None:
    from penthound.web.services.events import ScanEventBus

    async def run() -> list[int]:
        bus = ScanEventBus()
        queue = await bus.subscribe("s")
        # Shrink the queue so we can exercise the drop-oldest path deterministically.
        queue._maxsize = 2  # type: ignore[attr-defined]
        for i in range(4):
            bus.publish("s", {"n": i})
        return [queue.get_nowait()["n"], queue.get_nowait()["n"]]

    # Oldest events (0, 1) are dropped; newest two survive.
    assert asyncio.run(run()) == [2, 3]


# --------------------------------------------------------------------------- #
# Locked terminal-status transitions: a stop must not be clobbered.
# --------------------------------------------------------------------------- #


def test_try_set_terminal_honors_stop_and_finalized() -> None:
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    mgr = ScanManager()

    stopped = ScanRecord(scan_id="a", run_name="a", status="stopped")
    assert mgr._try_set_terminal(stopped, "completed") is False
    assert stopped.status == "stopped"

    finalized = ScanRecord(scan_id="b", run_name="b", status="running", finalized=True)
    assert mgr._try_set_terminal(finalized, "failed") is False
    assert finalized.status == "running"

    running = ScanRecord(scan_id="c", run_name="c", status="running")
    assert mgr._try_set_terminal(running, "completed") is True
    assert running.status == "completed"


def test_mark_failed_skips_a_stopped_scan(monkeypatch) -> None:
    from penthound.web.services import events
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    mgr = ScanManager()
    record = ScanRecord(scan_id="s", run_name="s", status="stopped")
    published: list = []
    monkeypatch.setattr(events.event_bus, "publish", lambda sid, ev: published.append(ev))

    mgr._mark_failed(record, "boom")

    assert record.status == "stopped"  # stop preserved
    assert record.error is None
    assert published == []  # no run.failed emitted


# --------------------------------------------------------------------------- #
# stop_scan defers the DefectDojo push + run-data save to the worker thread.
# --------------------------------------------------------------------------- #


def test_stop_scan_defers_run_data_save(monkeypatch) -> None:
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    class FakeTracer:
        def __init__(self) -> None:
            self.run_metadata: dict = {}
            self.saves = 0

        def save_run_data(self, mark_complete: bool = False) -> None:
            self.saves += 1

    tracer = FakeTracer()
    mgr = ScanManager()
    mgr._scans["s"] = ScanRecord(
        scan_id="s", run_name="s", status="running", tracer=tracer
    )
    monkeypatch.setattr(mgr, "_cleanup_sandbox", lambda sid: None)
    monkeypatch.setattr(mgr, "_request_stop_all_agents", lambda sid: None)

    assert mgr.stop_scan("s") is True
    assert mgr._scans["s"].status == "stopped"
    assert tracer.run_metadata["status"] == "stopped"
    # The save is deferred to the worker thread's finally block, so stop_scan
    # must NOT write run data concurrently with the still-running worker.
    assert tracer.saves == 0


# --------------------------------------------------------------------------- #
# Startup reconciliation of scans left "running" on disk after a crash.
# --------------------------------------------------------------------------- #


def test_reconcile_orphaned_scans_marks_running_as_failed(monkeypatch) -> None:
    from penthound.web.services.scan_manager import ScanManager

    run_dir = Path("penthound_runs") / "orphan-1"
    run_dir.mkdir(parents=True)
    (run_dir / "run_metadata.json").write_text(
        json.dumps({"run_id": "orphan-1", "status": "running"}), encoding="utf-8"
    )

    mgr = ScanManager()
    cleaned: list[str] = []
    monkeypatch.setattr(mgr, "_cleanup_sandbox", lambda sid: cleaned.append(sid))

    assert mgr.reconcile_orphaned_scans() == 1
    meta = json.loads((run_dir / "run_metadata.json").read_text(encoding="utf-8"))
    assert meta["status"] == "failed"
    assert meta["error"]
    assert meta["end_time"]
    assert cleaned == ["orphan-1"]


def test_reconcile_skips_terminal_and_in_memory(monkeypatch) -> None:
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    done = Path("penthound_runs") / "done-1"
    done.mkdir(parents=True)
    (done / "run_metadata.json").write_text(
        json.dumps({"run_id": "done-1", "status": "completed"}), encoding="utf-8"
    )
    live = Path("penthound_runs") / "live-1"
    live.mkdir(parents=True)
    (live / "run_metadata.json").write_text(
        json.dumps({"run_id": "live-1", "status": "running"}), encoding="utf-8"
    )

    mgr = ScanManager()
    # A scan still tracked in memory must not be reconciled.
    mgr._scans["live-1"] = ScanRecord(scan_id="live-1", run_name="live-1", status="running")
    monkeypatch.setattr(mgr, "_cleanup_sandbox", lambda sid: None)

    assert mgr.reconcile_orphaned_scans() == 0
    assert json.loads((done / "run_metadata.json").read_text())["status"] == "completed"
    assert json.loads((live / "run_metadata.json").read_text())["status"] == "running"


# --------------------------------------------------------------------------- #
# In-memory record eviction caps Tracer retention for a long-lived server.
# --------------------------------------------------------------------------- #


def test_prune_terminal_records_evicts_oldest(monkeypatch) -> None:
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    monkeypatch.setenv("PENTHOUND_MAX_INMEMORY_SCANS", "2")
    mgr = ScanManager()
    for i in range(5):
        mgr._scans[f"done-{i}"] = ScanRecord(
            scan_id=f"done-{i}", run_name=f"done-{i}", status="completed"
        )
    mgr._scans["live"] = ScanRecord(scan_id="live", run_name="live", status="running")

    mgr._prune_terminal_records()

    assert "live" in mgr._scans  # active records are never evicted
    remaining = sorted(s for s in mgr._scans if s.startswith("done-"))
    assert remaining == ["done-3", "done-4"]  # newest two kept, oldest three dropped


# --------------------------------------------------------------------------- #
# WebSocket TOCTOU: scan finishing after subscribe must replay history, not hang.
# --------------------------------------------------------------------------- #


def test_scan_stream_replays_when_finishing_after_subscribe(monkeypatch) -> None:
    from penthound.web.api import scans as scans_mod
    from penthound.web.app import create_app

    calls = {"n": 0}

    def fake_get_scan(scan_id: str) -> dict:
        calls["n"] += 1
        # Active on the first read (snapshot), terminal on the post-subscribe
        # recheck — the exact race the fix closes.
        status = "running" if calls["n"] == 1 else "completed"
        return {"id": scan_id, "status": status}

    monkeypatch.setattr(scans_mod.scan_manager, "get_scan", fake_get_scan)
    monkeypatch.setattr(
        scans_mod.scan_manager,
        "get_events",
        lambda sid: [{"type": "run.completed", "scan_id": sid}],
    )

    client = TestClient(create_app())
    with client.websocket_connect("/api/scans/s/stream") as ws:
        types = [ws.receive_json()["type"] for _ in range(3)]

    assert types == ["scan.snapshot", "run.completed", "scan.history.complete"]


# --------------------------------------------------------------------------- #
# Live backfill: a viewer joining a running scan gets prior activity replayed.
# --------------------------------------------------------------------------- #


def test_scan_stream_backfills_history_for_active_scan(monkeypatch) -> None:
    from penthound.web.api import scans as scans_mod
    from penthound.web.app import create_app

    monkeypatch.setattr(
        scans_mod.scan_manager, "get_scan", lambda sid: {"id": sid, "status": "running"}
    )
    monkeypatch.setattr(
        scans_mod.scan_manager,
        "get_persisted_events",
        lambda sid: [
            {"type": "run.started", "scan_id": sid},
            {"type": "agent.created", "scan_id": sid, "actor": {"agent_id": "a1"}},
        ],
    )

    client = TestClient(create_app())
    with client.websocket_connect("/api/scans/s/stream") as ws:
        # snapshot, then replayed history, then the backfill-complete marker.
        types = [ws.receive_json()["type"] for _ in range(4)]

    assert types == [
        "scan.snapshot",
        "run.started",
        "agent.created",
        "scan.backfill.complete",
    ]


# --------------------------------------------------------------------------- #
# Transient typing deltas are live-only and must not bloat the on-disk log.
# --------------------------------------------------------------------------- #


def test_publish_event_skips_transient_stream_events() -> None:
    from penthound.web.services.scan_manager import ScanManager

    mgr = ScanManager()
    jsonl = Path("penthound_runs") / "s1" / "scan_events.jsonl"

    mgr._publish_event("s1", {"type": "stream.delta", "scan_id": "s1", "payload": {"content": "x"}})
    mgr._publish_event("s1", {"type": "stream.end", "scan_id": "s1"})
    assert not jsonl.exists()  # transient typing events are never persisted

    mgr._publish_event("s1", {"type": "run.started", "scan_id": "s1"})
    assert jsonl.exists()
    assert "run.started" in jsonl.read_text(encoding="utf-8")
    assert "stream.delta" not in jsonl.read_text(encoding="utf-8")


def test_get_persisted_events_reads_disk_regardless_of_state() -> None:
    from penthound.web.services.scan_manager import ScanManager

    run_dir = Path("penthound_runs") / "s2"
    run_dir.mkdir(parents=True)
    (run_dir / "scan_events.jsonl").write_text(
        '{"type": "run.started", "scan_id": "s2"}\n', encoding="utf-8"
    )

    mgr = ScanManager()
    events = mgr.get_persisted_events("s2")
    assert [e["type"] for e in events] == ["run.started"]
    assert mgr.get_persisted_events("missing-xyz") == []
