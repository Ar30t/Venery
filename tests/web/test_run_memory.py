import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from penthound.web.app import create_app
from penthound.web.services.run_memory import copy_parent_run_memory


def _make_parent_with_memory(tmp_path: Path) -> tuple[Path, Path]:
    parent_id = "parent-memory-run"
    parent_dir = tmp_path / "penthound_runs" / parent_id
    notes_dir = parent_dir / "notes"
    wiki_dir = parent_dir / "wiki"
    vuln_dir = parent_dir / "vulnerabilities"
    notes_dir.mkdir(parents=True)
    wiki_dir.mkdir(parents=True)
    vuln_dir.mkdir(parents=True)

    note_event = {
        "timestamp": "2026-05-26T10:00:00+00:00",
        "op": "create",
        "note_id": "note-1",
        "note": {
            "title": "App map",
            "category": "wiki",
            "content": "API routes discovered",
            "tags": ["recon"],
            "wiki_filename": "note-1-app-map.md",
        },
    }
    (notes_dir / "notes.jsonl").write_text(json.dumps(note_event) + "\n", encoding="utf-8")
    (wiki_dir / "note-1-app-map.md").write_text("# App map\n\nRoutes list\n", encoding="utf-8")
    (vuln_dir / "vuln-0001.md").write_text("# Finding 1\n", encoding="utf-8")

    child_dir = tmp_path / "penthound_runs" / "child-memory-run"
    return parent_dir, child_dir


def test_copy_parent_run_memory_notes_wiki_and_prior_reports(tmp_path: Path) -> None:
    parent_dir, child_dir = _make_parent_with_memory(tmp_path)

    stats = copy_parent_run_memory(
        parent_dir,
        child_dir,
        parent_run_id="parent-memory-run",
    )

    assert stats["notes_events"] == 1
    assert stats["wiki_files"] == ["note-1-app-map.md"]
    assert stats["prior_report_files"] == ["vuln-0001.md"]

    assert (child_dir / "notes" / "notes.jsonl").exists()
    assert (child_dir / "wiki" / "note-1-app-map.md").exists()
    assert (child_dir / "prior_findings" / "vuln-0001.md").exists()
    assert not (child_dir / "vulnerabilities" / "vuln-0001.md").exists()

    manifest = json.loads((child_dir / "run_memory.json").read_text(encoding="utf-8"))
    assert manifest["parent_run_id"] == "parent-memory-run"
    assert manifest["notes_events"] == 1


def test_copy_parent_run_memory_empty_parent(tmp_path: Path) -> None:
    parent_dir = tmp_path / "penthound_runs" / "empty-parent"
    parent_dir.mkdir(parents=True)
    child_dir = tmp_path / "penthound_runs" / "empty-child"

    stats = copy_parent_run_memory(
        parent_dir,
        child_dir,
        parent_run_id="empty-parent",
    )

    assert stats["notes_events"] == 0
    assert stats["wiki_files"] == []
    assert stats["prior_report_files"] == []
    assert (child_dir / "run_memory.json").exists()


def _make_parent_run(tmp_path: Path, finding_count: int = 2) -> Path:
    parent_id = "parent-run-rerun"
    run_dir = tmp_path / "penthound_runs" / parent_id
    vuln_dir = run_dir / "vulnerabilities"
    notes_dir = run_dir / "notes"
    wiki_dir = run_dir / "wiki"
    vuln_dir.mkdir(parents=True)
    notes_dir.mkdir(parents=True)
    wiki_dir.mkdir(parents=True)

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
    (notes_dir / "notes.jsonl").write_text(
        json.dumps(
            {
                "timestamp": "2026-05-26T10:00:00+00:00",
                "op": "create",
                "note_id": "plan-1",
                "note": {
                    "title": "Test plan",
                    "category": "plan",
                    "content": "Scope and approach",
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (wiki_dir / "repo-map.md").write_text("# Repo map\n", encoding="utf-8")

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


def test_rerun_copies_parent_memory(monkeypatch, parent_run: Path, tmp_path: Path) -> None:
    from penthound.web.services import scan_manager as sm

    captured: dict[str, object] = {}

    async def noop_warmup() -> None:
        return None

    def fake_launch(self, **kwargs):
        captured["scan_config"] = kwargs["scan_config"]
        captured["run_name"] = kwargs["run_name"]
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

    run_name = captured["run_name"]
    assert isinstance(run_name, str)
    child_dir = tmp_path / "penthound_runs" / run_name
    assert (child_dir / "notes" / "notes.jsonl").exists()
    assert (child_dir / "wiki" / "repo-map.md").exists()
    assert (child_dir / "prior_findings" / "vuln-0001.md").exists()
    assert (child_dir / "run_memory.json").exists()

    scan_config = captured["scan_config"]
    assert isinstance(scan_config, dict)
    inherited = scan_config.get("inherited_memory")
    assert isinstance(inherited, dict)
    assert inherited.get("notes_events") == 1
    assert "repo-map.md" in inherited.get("wiki_files", [])
    assert "vuln-0001.md" in inherited.get("prior_report_files", [])

    instructions = scan_config.get("user_instructions", "")
    assert "Inherited memory from parent run" in instructions
    assert "prior_findings/" in instructions
