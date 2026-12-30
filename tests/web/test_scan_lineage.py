import json
from pathlib import Path

from fastapi.testclient import TestClient

from penthound.web.app import create_app
from penthound.web.services.run_loader import load_run_summary


def _make_rerun_child_run(tmp_path: Path) -> Path:
    run_dir = tmp_path / "penthound_runs" / "child-rerun-lineage"
    run_dir.mkdir(parents=True)
    (run_dir / "vulnerabilities").mkdir()

    metadata = {
        "run_id": "child-rerun-lineage",
        "run_name": "child-rerun-lineage",
        "status": "completed",
        "parent_run_id": "parent-run-rerun",
        "rerun": True,
        "scan_config": {
            "parent_run_id": "parent-run-rerun",
            "rerun": True,
            "inherited_memory": {
                "notes_events": 3,
                "wiki_files": ["repo-map.md"],
                "prior_report_files": ["vuln-0001.md"],
            },
        },
    }
    (run_dir / "run_metadata.json").write_text(json.dumps(metadata), encoding="utf-8")
    (run_dir / "prior_findings_snapshot.json").write_text(
        json.dumps(
            [
                {"id": "vuln-0001", "title": "A", "severity": "high"},
                {"id": "vuln-0002", "title": "B", "severity": "medium"},
            ]
        ),
        encoding="utf-8",
    )
    (run_dir / "prior_validations.json").write_text(
        json.dumps(
            {
                "vuln-0001": {
                    "prior_finding_id": "vuln-0001",
                    "status": "confirmed",
                    "validation_notes": "Still there",
                }
            }
        ),
        encoding="utf-8",
    )
    return run_dir


def test_load_run_summary_lineage_fields(tmp_path: Path) -> None:
    run_dir = _make_rerun_child_run(tmp_path)

    summary = load_run_summary(run_dir)
    assert summary["parent_run_id"] == "parent-run-rerun"
    assert summary["rerun"] is True
    assert summary["prior_finding_count"] == 2
    assert summary["prior_validated_count"] == 1


def test_list_scans_includes_lineage_fields(tmp_path: Path) -> None:
    _make_rerun_child_run(tmp_path)

    client = TestClient(create_app())
    response = client.get("/api/scans")
    assert response.status_code == 200
    scans = response.json()
    match = next((s for s in scans if s["id"] == "child-rerun-lineage"), None)
    assert match is not None
    assert match["parent_run_id"] == "parent-run-rerun"
    assert match["rerun"] is True
    assert match["prior_finding_count"] == 2
    assert match["prior_validated_count"] == 1


def test_get_scan_detail_includes_inherited_memory(tmp_path: Path) -> None:
    _make_rerun_child_run(tmp_path)

    client = TestClient(create_app())
    response = client.get("/api/scans/child-rerun-lineage")
    assert response.status_code == 200
    detail = response.json()
    assert detail["parent_run_id"] == "parent-run-rerun"
    assert detail["rerun"] is True
    inherited = detail["scan_config"]["inherited_memory"]
    assert inherited["notes_events"] == 3
    assert "repo-map.md" in inherited["wiki_files"]
