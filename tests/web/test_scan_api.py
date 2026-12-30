from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from penthound.web.app import create_app


@pytest.fixture
def disk_run(tmp_path: Path) -> str:
    """A finished run with two findings on disk (conftest chdirs into tmp_path)."""
    run_id = "example-com_abcd"
    vuln_dir = tmp_path / "penthound_runs" / run_id / "vulnerabilities"
    vuln_dir.mkdir(parents=True)
    rows = ["id,title,severity,timestamp,file"]
    for num, title, severity in ((1, "Example SQL injection", "HIGH"), (2, "Example XSS", "LOW")):
        name = f"vuln-000{num}"
        (vuln_dir / f"{name}.md").write_text(
            f"# {title}\n\n**ID:** {name}\n**Severity:** {severity}\n"
            "**Found:** 2026-01-01 10:00:00 UTC\n\n## Description\n\nExample.\n",
            encoding="utf-8",
        )
        rows.append(f"{name},{title},{severity},2026-01-01 10:00:00 UTC,vulnerabilities/{name}.md")
    run_dir = vuln_dir.parent
    (run_dir / "vulnerabilities.csv").write_text("\n".join(rows) + "\n", encoding="utf-8")
    (run_dir / "penetration_test_report.md").write_text("# Report\n\nDone.", encoding="utf-8")
    return run_id


def test_health_endpoint() -> None:
    client = TestClient(create_app())
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_list_scans_empty() -> None:
    client = TestClient(create_app())
    response = client.get("/api/scans")
    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_get_config() -> None:
    client = TestClient(create_app())
    response = client.get("/api/config")
    assert response.status_code == 200
    data = response.json()
    assert "penthound_llm" in data
    assert "has_api_key" in data
    assert "has_git_pat" in data
    assert "penthound_defectdojo_product_id" in data
    assert "has_defectdojo_api_key" in data
    assert "penthound_git_pat" not in data
    assert "penthound_defectdojo_api_key" not in data


def test_update_config_git_pat_not_returned(monkeypatch) -> None:
    client = TestClient(create_app())
    response = client.put(
        "/api/config",
        json={"penthound_git_pat": "ghp_test_secret_value"},
    )
    assert response.status_code == 200
    get_resp = client.get("/api/config")
    assert get_resp.json()["has_git_pat"] is True
    assert "ghp_test_secret_value" not in str(get_resp.json())


def test_update_config_defectdojo(monkeypatch) -> None:
    client = TestClient(create_app())
    response = client.put(
        "/api/config",
        json={
            "penthound_defectdojo_enabled": "1",
            "penthound_defectdojo_url": "https://dojo.example.com",
            "penthound_defectdojo_api_key": "dd-secret-token",
            "penthound_defectdojo_product_id": "3",
            "penthound_defectdojo_engagement_id": "7",
        },
    )
    assert response.status_code == 200
    get_resp = client.get("/api/config")
    data = get_resp.json()
    assert data["penthound_defectdojo_enabled"] == "1"
    assert data["penthound_defectdojo_url"] == "https://dojo.example.com"
    assert data["penthound_defectdojo_product_id"] == "3"
    assert data["penthound_defectdojo_engagement_id"] == "7"
    assert data["has_defectdojo_api_key"] is True
    assert data["defectdojo_configured"] is True
    assert "dd-secret-token" not in str(data)


def test_defectdojo_validate_endpoint(monkeypatch) -> None:
    from unittest.mock import patch

    client = TestClient(create_app())
    with patch(
        "penthound.web.app.validate_connection",
        return_value={
            "ok": True,
            "enabled": True,
            "checks": ["engagement 7 reachable"],
            "errors": [],
        },
    ):
        response = client.get("/api/defectdojo/validate")
    assert response.status_code == 200
    data = response.json()
    assert data["ok"] is True
    assert "engagement 7 reachable" in data["checks"]


def test_get_active_scan_detail() -> None:
    from penthound.telemetry.tracer import Tracer
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    manager = ScanManager()
    tracer = Tracer("test-run-detail")
    tracer.run_metadata["defectdojo_errors"] = ["batch import: timeout"]
    record = ScanRecord(
        scan_id="test-run-detail",
        run_name="test-run-detail",
        status="running",
        tracer=tracer,
    )
    manager._scans["test-run-detail"] = record

    detail = manager.get_scan("test-run-detail")
    assert detail is not None
    assert detail["id"] == "test-run-detail"
    assert "stats" in detail
    assert "total" in detail["stats"]
    assert detail["defectdojo_errors"] == ["batch import: timeout"]


def test_preview_diff_endpoint() -> None:
    from unittest.mock import patch

    client = TestClient(create_app())
    with patch(
        "penthound.web.api.scans.scan_manager.preview_diff_scope",
        return_value={
            "ok": True,
            "scope": {"analyzable_files_count": 2, "base_ref": "refs/remotes/origin/main"},
        },
    ):
        response = client.post(
            "/api/scans/preview-diff",
            json={"repo_url": "https://github.com/org/repo", "diff_base": "main"},
        )
    assert response.status_code == 200
    assert response.json()["scope"]["analyzable_files_count"] == 2


def test_diff_base_option_injection_is_rejected() -> None:
    client = TestClient(create_app())
    bad = "origin/--upload-pack=touch /tmp/x"
    for path, body in (
        ("/api/scans/preview-diff", {"repo_url": "https://github.com/org/repo"}),
        ("/api/scans", {"targets": ["https://github.com/org/repo"], "scope_mode": "diff"}),
    ):
        assert client.post(path, json={**body, "diff_base": bad}).status_code == 422


@pytest.mark.parametrize("rerun", [False, True])
def test_local_code_target_is_refused_by_default(monkeypatch, tmp_path: Path, rerun: bool) -> None:
    from penthound.web.schemas import ScanCreateRequest, ScanRerunRequest
    from penthound.web.services import scan_manager as sm

    monkeypatch.delenv("PENTHOUND_LOCAL_CODE_ROOT", raising=False)
    monkeypatch.setattr(sm.ScanManager, "_validate_prerequisites", lambda _self: None)
    monkeypatch.setattr(sm.ScanManager, "_ensure_runtime_ready", lambda _self: None)
    manager = sm.ScanManager()
    if not rerun:
        with pytest.raises(ValueError, match="disabled"):
            manager.start_scan(ScanCreateRequest(targets=[str(tmp_path)]))
        return

    # A parent recorded before the restriction must not carry its path through.
    target = {"type": "local_code", "details": {"target_path": str(tmp_path)}}
    monkeypatch.setattr(sm, "get_run_dir", lambda _id: tmp_path)
    monkeypatch.setattr(sm, "load_run_summary", lambda _dir: {"status": "completed"})
    monkeypatch.setattr(
        sm, "load_run_metadata", lambda _dir: {"scan_config": {"targets": [target]}}
    )
    with pytest.raises(ValueError, match="disabled"):
        manager.start_rerun("parent", ScanRerunRequest())


def test_stop_agent_rejects_root() -> None:
    from penthound.tools.agents_graph import agents_graph_actions as graph
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    manager = ScanManager()
    manager._scans["scan-1"] = ScanRecord(
        scan_id="scan-1",
        run_name="scan-1",
        status="running",
        tracer=None,
    )

    scan_graph = graph.get_scan_graph("scan-1")
    scan_graph.clear()
    scan_graph.nodes["root-1"] = {"name": "Root", "parent_id": None, "status": "running"}

    result = manager.stop_agent("scan-1", "root-1")
    assert result["success"] is False
    assert "root" in result["error"].lower()


def test_stop_agent_subagent(monkeypatch) -> None:
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    manager = ScanManager()
    manager._scans["scan-1"] = ScanRecord(
        scan_id="scan-1",
        run_name="scan-1",
        status="running",
        tracer=None,
    )

    import penthound.tools.agents_graph.agents_graph_actions as graph

    scan_graph = graph.get_scan_graph("scan-1")
    scan_graph.clear()
    scan_graph.nodes["root-1"] = {"name": "Root", "parent_id": None, "status": "running"}
    scan_graph.nodes["sub-1"] = {"name": "Sub", "parent_id": "root-1", "status": "running"}

    called: list[str] = []

    def fake_stop(agent_id: str, scan_id: str | None = None) -> dict:
        called.append(agent_id)
        return {"success": True, "agent_id": agent_id, "message": "stopped"}

    monkeypatch.setattr(graph, "stop_agent", fake_stop)

    result = manager.stop_agent("scan-1", "sub-1")
    assert result["success"] is True
    assert called == ["sub-1"]


def test_stop_agent_api_endpoint(monkeypatch) -> None:
    from penthound.web.services import scan_manager as sm

    monkeypatch.setattr(
        sm.scan_manager,
        "stop_agent",
        lambda scan_id, agent_id: {"success": True, "agent_id": agent_id},
    )
    client = TestClient(create_app())
    response = client.post("/api/scans/scan-1/agents/sub-1/stop")
    assert response.status_code == 200
    assert response.json()["success"] is True


def test_stop_scan_stops_agents_and_cleans_sandbox(monkeypatch) -> None:
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    manager = ScanManager()
    manager._scans["scan-1"] = ScanRecord(
        scan_id="scan-1",
        run_name="scan-1",
        status="running",
        tracer=None,
    )

    class FakeState:
        def __init__(self) -> None:
            self.stop_requested = False

        def request_stop(self) -> None:
            self.stop_requested = True

    class FakeAgent:
        def __init__(self) -> None:
            self.state = FakeState()
            self.cancelled = False

        def cancel_current_execution(self) -> None:
            self.cancelled = True

    fake_agent = FakeAgent()
    cleanup_calls: list[str] = []

    import penthound.tools.agents_graph.agents_graph_actions as graph

    scan_graph = graph.get_scan_graph("scan-1")
    scan_graph.clear()
    scan_graph.instances["root-1"] = fake_agent

    monkeypatch.setattr(
        manager,
        "_cleanup_sandbox",
        lambda scan_id: cleanup_calls.append("cleanup"),
    )

    assert manager.stop_scan("scan-1") is True
    assert fake_agent.state.stop_requested is True
    assert fake_agent.cancelled is True
    assert manager._scans["scan-1"].status == "stopped"
    assert cleanup_calls == ["cleanup"]

    scan_graph.clear()


def test_stop_scan_unknown_scan() -> None:
    from penthound.web.services.scan_manager import ScanManager

    manager = ScanManager()
    assert manager.stop_scan("missing") is False


def test_finalize_scan_completed_idempotent(monkeypatch) -> None:
    from penthound.web.services import events
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    manager = ScanManager()
    record = ScanRecord(scan_id="scan-1", run_name="scan-1", status="running")
    cleanup_calls: list[str] = []
    published: list[tuple[str, dict]] = []

    monkeypatch.setattr(
        manager,
        "_cleanup_sandbox",
        lambda scan_id: cleanup_calls.append("cleanup"),
    )
    monkeypatch.setattr(
        events.event_bus,
        "publish",
        lambda scan_id, event: published.append((scan_id, event)),
    )

    manager._finalize_scan_completed(record)
    assert record.status == "completed"
    assert record.finalized is True
    assert cleanup_calls == ["cleanup"]
    assert published[0][0] == "scan-1"
    assert published[0][1]["type"] == "run.completed"

    manager._finalize_scan_completed(record)
    assert cleanup_calls == ["cleanup"]
    assert len(published) == 1


def test_maybe_finalize_scan_from_event(monkeypatch) -> None:
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    manager = ScanManager()
    record = ScanRecord(scan_id="scan-2", run_name="scan-2", status="running")
    finalize_calls: list[ScanRecord] = []

    monkeypatch.setattr(
        manager,
        "_finalize_scan_completed",
        lambda rec: finalize_calls.append(rec),
    )

    manager._maybe_finalize_scan_from_event(
        record,
        {"type": "finding.reviewed", "payload": {"scan_completed": True}},
    )
    assert finalize_calls == [record]

    finalize_calls.clear()
    manager._maybe_finalize_scan_from_event(
        record,
        {"type": "finding.reviewed", "payload": {"scan_completed": False}},
    )
    assert finalize_calls == []


def test_sandbox_lost_event_fails_the_run(monkeypatch) -> None:
    """A lost sandbox is fatal: the run must reach a terminal 'failed' state (not
    hang in 'running'), so the UI can't show it both running and failed."""
    from penthound.web.services import events
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    manager = ScanManager()
    record = ScanRecord(scan_id="scan-lost", run_name="scan-lost", status="running")
    published: list[tuple[str, dict]] = []
    monkeypatch.setattr(
        events.event_bus,
        "publish",
        lambda scan_id, event: published.append((scan_id, event)),
    )

    manager._maybe_finalize_scan_from_event(
        record,
        {"type": "sandbox.lost", "payload": {"error": "tool server down"}},
    )

    assert record.status == "failed"
    assert record.error == "tool server down"
    assert any(e["type"] == "run.failed" for _, e in published)


def test_sandbox_lost_honors_prior_stop(monkeypatch) -> None:
    """A late sandbox.lost must not clobber a user-initiated stop."""
    from penthound.web.services import events
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    manager = ScanManager()
    record = ScanRecord(scan_id="scan-stop", run_name="scan-stop", status="stopped")
    monkeypatch.setattr(events.event_bus, "publish", lambda scan_id, event: None)

    manager._maybe_finalize_scan_from_event(
        record,
        {"type": "sandbox.lost", "payload": {"error": "tool server down"}},
    )

    assert record.status == "stopped"


def test_late_completion_does_not_override_sandbox_lost_failure(monkeypatch) -> None:
    """After sandbox.lost fails the run from the event callback, a worker thread
    that later reaches its normal-completion path must NOT emit run.completed or
    flip the status back — otherwise the UI regains the running/failed split."""
    from penthound.web.services import events
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    manager = ScanManager()
    record = ScanRecord(scan_id="scan-race", run_name="scan-race", status="running")
    published: list[tuple[str, dict]] = []
    monkeypatch.setattr(manager, "_cleanup_sandbox", lambda scan_id: None)
    monkeypatch.setattr(
        events.event_bus,
        "publish",
        lambda scan_id, event: published.append((scan_id, event)),
    )

    # 1) sandbox.lost finalizes the run to failed
    manager._maybe_finalize_scan_from_event(
        record, {"type": "sandbox.lost", "payload": {"error": "tool server down"}}
    )
    # 2) worker thread later unwinds and tries to complete normally
    manager._finalize_scan_completed(record)

    assert record.status == "failed"
    types = [e["type"] for _, e in published]
    assert "run.failed" in types
    assert "run.completed" not in types

    # 3) worker's except branch may re-fail — must not duplicate run.failed
    manager._mark_failed(record, "same error again")
    assert types.count("run.failed") == 1
    assert [e["type"] for _, e in published].count("run.failed") == 1


def test_record_summary_shows_completed_when_tracer_finished() -> None:
    from penthound.telemetry.tracer import Tracer
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    manager = ScanManager()
    tracer = Tracer("scan-3")
    tracer.scan_results = {"scan_completed": True}
    record = ScanRecord(
        scan_id="scan-3",
        run_name="scan-3",
        status="running",
        tracer=tracer,
    )

    summary = manager._record_to_summary("scan-3", record)
    assert summary["status"] == "completed"


def test_stop_agent_api_returns_400_on_failure(monkeypatch) -> None:
    from penthound.web.services import scan_manager as sm

    monkeypatch.setattr(
        sm.scan_manager,
        "stop_agent",
        lambda scan_id, agent_id: {"success": False, "error": "Agent not found"},
    )

    client = TestClient(create_app())
    response = client.post("/api/scans/scan-1/agents/missing/stop")
    assert response.status_code == 400


def test_get_findings_from_disk(disk_run: str) -> None:
    client = TestClient(create_app())
    response = client.get(f"/api/scans/{disk_run}/findings")
    assert response.status_code == 200
    assert [(f["title"], f["severity"]) for f in response.json()] == [
        ("Example SQL injection", "high"),
        ("Example XSS", "low"),
    ]


def test_get_scan_from_disk(disk_run: str) -> None:
    client = TestClient(create_app())
    response = client.get(f"/api/scans/{disk_run}")
    assert response.status_code == 200
    detail = response.json()
    assert detail["status"] == "completed"
    assert detail["finding_count"] == 2
    assert "report_preview" in detail


def test_get_events_empty_for_missing_scan() -> None:
    client = TestClient(create_app())
    response = client.get("/api/scans/nonexistent-run-xyz/events")
    assert response.status_code == 200
    assert response.json()["events"] == []


def test_get_events_from_disk(tmp_path: Path, monkeypatch) -> None:
    from penthound.web.services import run_loader

    run_dir = tmp_path / "penthound_runs" / "test-run-events"
    run_dir.mkdir(parents=True)
    (run_dir / "scan_events.jsonl").write_text(
        '{"type": "run.completed", "scan_id": "test-run-events"}\n',
        encoding="utf-8",
    )

    original_runs = run_loader._RUNS_DIR
    monkeypatch.setattr(run_loader, "_RUNS_DIR", tmp_path / "penthound_runs")

    client = TestClient(create_app())
    response = client.get("/api/scans/test-run-events/events")
    assert response.status_code == 200
    events = response.json()["events"]
    assert len(events) == 1
    assert events[0]["type"] == "run.completed"

    monkeypatch.setattr(run_loader, "_RUNS_DIR", original_runs)


def test_delete_scan_terminal_disk_run(tmp_path: Path) -> None:
    run_dir = tmp_path / "penthound_runs" / "completed-run-1"
    run_dir.mkdir(parents=True)
    (run_dir / "penetration_test_report.md").write_text("# Report", encoding="utf-8")

    client = TestClient(create_app())
    response = client.delete("/api/scans/completed-run-1")
    assert response.status_code == 200
    assert response.json()["success"] is True
    assert not run_dir.exists()


def test_delete_scan_active_in_memory(monkeypatch) -> None:
    from penthound.web.services.scan_manager import ScanManager, ScanRecord

    manager = ScanManager()
    manager._scans["active-run"] = ScanRecord(
        scan_id="active-run",
        run_name="active-run",
        status="running",
    )

    monkeypatch.setattr("penthound.web.api.scans.scan_manager", manager)

    client = TestClient(create_app())
    response = client.delete("/api/scans/active-run")
    assert response.status_code == 409
    assert "stop" in response.json()["detail"].lower()


def test_delete_scan_missing() -> None:
    client = TestClient(create_app())
    response = client.delete("/api/scans/nonexistent-run-xyz")
    assert response.status_code == 404


def test_delete_scan_invalid_id() -> None:
    client = TestClient(create_app())
    response = client.delete("/api/scans/foo..bar")
    assert response.status_code == 400


def test_delete_scan_manager_unit(tmp_path: Path, monkeypatch) -> None:
    from penthound.web.services import run_loader
    from penthound.web.services.scan_manager import ScanActiveError, ScanManager, ScanRecord

    runs_root = tmp_path / "penthound_runs"
    run_dir = runs_root / "stopped-run"
    run_dir.mkdir(parents=True)
    (run_dir / "notes").mkdir()

    monkeypatch.setattr(run_loader, "_RUNS_DIR", runs_root)

    manager = ScanManager()
    manager._scans["stopped-run"] = ScanRecord(
        scan_id="stopped-run",
        run_name="stopped-run",
        status="stopped",
    )

    assert manager.delete_scan("stopped-run") is True
    assert not run_dir.exists()
    assert "stopped-run" not in manager._scans

    manager._scans["running-run"] = ScanRecord(
        scan_id="running-run",
        run_name="running-run",
        status="running",
    )
    with pytest.raises(ScanActiveError):
        manager.delete_scan("running-run")
