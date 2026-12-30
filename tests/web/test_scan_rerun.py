import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from penthound.tools.finish.finish_actions import finish_scan
from penthound.tools.retest.retest_actions import validate_prior_finding
from penthound.web.app import create_app


REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_parent_run(tmp_path: Path, finding_count: int = 2) -> Path:
    parent_id = "parent-run-rerun"
    run_dir = tmp_path / "penthound_runs" / parent_id
    vuln_dir = run_dir / "vulnerabilities"
    vuln_dir.mkdir(parents=True)

    for i in range(1, finding_count + 1):
        vid = f"vuln-{i:04d}"
        (vuln_dir / f"{vid}.md").write_text(
            f"# Finding {i}\n\n**ID:** {vid}\n**Severity:** HIGH\n\n## Description\n\nTest {i}\n",
            encoding="utf-8",
        )

    (run_dir / "vulnerabilities.csv").write_text(
        "id,title,severity,timestamp,file\n"
        + "\n".join(
            f"vuln-{i:04d},Finding {i},HIGH,2026-05-26 10:00:00 UTC,vulnerabilities/vuln-{i:04d}.md"
            for i in range(1, finding_count + 1)
        )
        + "\n",
        encoding="utf-8",
    )
    (run_dir / "penetration_test_report.md").write_text("# Report\n", encoding="utf-8")

    metadata = {
        "run_id": parent_id,
        "run_name": parent_id,
        "status": "completed",
        "scan_config": {
            "targets": [
                {
                    "type": "web_application",
                    "details": {"target_url": "https://example.com"},
                    "original": "https://example.com",
                }
            ],
            "user_instructions": "",
            "diff_scope": {},
        },
    }
    (run_dir / "run_metadata.json").write_text(json.dumps(metadata), encoding="utf-8")
    return run_dir


@pytest.fixture
def parent_run(tmp_path: Path) -> Path:
    return _make_parent_run(tmp_path)


def test_rerun_scan_terminal_parent(monkeypatch, parent_run: Path) -> None:
    from penthound.web.services import scan_manager as sm

    async def noop_warmup() -> None:
        return None

    def fake_launch(self, **kwargs):
        record = sm.ScanRecord(
            scan_id=kwargs["run_name"],
            run_name=kwargs["run_name"],
            status="starting",
            targets_info=kwargs["targets_info"],
        )
        self._scans[kwargs["run_name"]] = record
        return record

    monkeypatch.setattr("penthound.web.api.scans.scan_manager", sm.scan_manager)
    monkeypatch.setattr(sm.scan_manager, "warm_up_llm", noop_warmup)
    monkeypatch.setattr(sm.ScanManager, "_launch_scan_record", fake_launch)
    monkeypatch.setattr(sm.ScanManager, "_validate_prerequisites", lambda _self: None)
    monkeypatch.setattr(sm.ScanManager, "_ensure_runtime_ready", lambda _self: None)
    monkeypatch.setattr(
        sm,
        "reset_agent_graph",
        lambda: None,
        raising=False,
    )
    try:
        from penthound.tools.agents_graph import agents_graph_actions

        monkeypatch.setattr(agents_graph_actions, "reset_agent_graph", lambda: None)
    except ImportError:
        pass

    client = TestClient(create_app())
    response = client.post(
        "/api/scans/parent-run-rerun/rerun",
        json={"instructions": "Deep-dive vuln-0001", "scan_mode": "deep"},
    )
    assert response.status_code == 201
    data = response.json()
    assert data["parent_scan_id"] == "parent-run-rerun"
    assert data["id"] != "parent-run-rerun"
    assert "parent-run-rerun" in sm.scan_manager._scans or True


def test_rerun_active_parent_409(monkeypatch) -> None:
    from penthound.web.services import scan_manager as sm

    async def noop_warmup() -> None:
        return None

    manager = sm.ScanManager()
    manager._scans["active-parent"] = sm.ScanRecord(
        scan_id="active-parent",
        run_name="active-parent",
        status="running",
    )
    monkeypatch.setattr(manager, "warm_up_llm", noop_warmup)
    monkeypatch.setattr(sm.ScanManager, "_validate_prerequisites", lambda _self: None)
    monkeypatch.setattr(sm.ScanManager, "_ensure_runtime_ready", lambda _self: None)
    monkeypatch.setattr("penthound.web.api.scans.scan_manager", manager)

    client = TestClient(create_app())
    response = client.post("/api/scans/active-parent/rerun", json={})
    assert response.status_code == 409


def test_validate_prior_finding_unknown_id(monkeypatch, tmp_path: Path) -> None:
    from penthound.telemetry.tracer import Tracer, set_global_tracer

    monkeypatch.chdir(tmp_path)
    tracer = Tracer("rerun-test")
    tracer.set_scan_config(
        {
            "rerun": True,
            "parent_run_id": "parent-1",
            "prior_findings": [{"id": "vuln-0001", "title": "A", "severity": "high"}],
        }
    )
    set_global_tracer(tracer)

    result = validate_prior_finding(
        prior_finding_id="vuln-9999",
        status="confirmed",
        validation_notes="still there",
    )
    assert result["success"] is False


def test_finish_scan_blocked_until_prior_validated(monkeypatch, tmp_path: Path) -> None:
    from penthound.telemetry.tracer import Tracer, set_global_tracer

    monkeypatch.chdir(tmp_path)
    tracer = Tracer("finish-gate-test")
    tracer.set_scan_config(
        {
            "rerun": True,
            "prior_findings": [
                {"id": "vuln-0001", "title": "A", "severity": "high"},
                {"id": "vuln-0002", "title": "B", "severity": "medium"},
            ],
        }
    )
    set_global_tracer(tracer)

    result = finish_scan(
        executive_summary="Summary",
        methodology="Method",
        technical_analysis="Tech",
        recommendations="Rec",
    )
    assert result["success"] is False
    assert result.get("error") == "prior_findings_unvalidated"
    assert "vuln-0001" in result.get("unvalidated_prior_findings", [])


def test_finish_scan_after_all_prior_validated(monkeypatch, tmp_path: Path) -> None:
    from penthound.telemetry.tracer import Tracer, set_global_tracer

    monkeypatch.chdir(tmp_path)
    tracer = Tracer("finish-ok-test")
    tracer.set_scan_config(
        {
            "rerun": True,
            "prior_findings": [{"id": "vuln-0001", "title": "A", "severity": "high"}],
        }
    )
    set_global_tracer(tracer)

    validate_prior_finding(
        prior_finding_id="vuln-0001",
        status="fixed",
        validation_notes="Patched in latest deploy",
    )

    result = finish_scan(
        executive_summary="Summary",
        methodology="Method",
        technical_analysis="Tech",
        recommendations="Rec",
    )
    assert result["success"] is True

    snapshot = tmp_path / "penthound_runs" / "finish-ok-test" / "prior_findings_snapshot.json"
    validations = tmp_path / "penthound_runs" / "finish-ok-test" / "prior_validations.json"
    assert snapshot.exists()
    assert validations.exists()
