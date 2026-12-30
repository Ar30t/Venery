"""API + loader tests for proof certificates and the proof-backed attack graph."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from penthound.web.app import create_app
from penthound.web.services.run_loader import (
    load_attack_graph,
    load_proof_certificate,
    parse_vuln_markdown,
)


def _write_run(tmp_path: Path) -> tuple[str, Path]:
    run_id = "proof-api-run"
    run_dir = tmp_path / "penthound_runs" / run_id
    vuln_dir = run_dir / "vulnerabilities"
    vuln_dir.mkdir(parents=True)

    (vuln_dir / "vuln-0001.md").write_text(
        """# Proofed SSRF

**ID:** vuln-0001
**Severity:** HIGH
**Found:** 2026-01-01 10:00:00 UTC
**CWE:** CWE-918
**Verified:** true
**Proof status:** proven
**Judge verdict:** accepted
**Proof certificate:** proof-abc123

## Description

SSRF.

## PoC Verification Evidence

- **Status:** completed
- **Exit Code:** 0
""",
        encoding="utf-8",
    )
    (run_dir / "vulnerabilities.csv").write_text(
        "id,title,severity,timestamp,file\n"
        "vuln-0001,Proofed SSRF,HIGH,2026-01-01 10:00:00 UTC,vulnerabilities/vuln-0001.md\n",
        encoding="utf-8",
    )
    (run_dir / "run_metadata.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "run_name": run_id,
                "status": "completed",
                "start_time": "2026-01-01T10:00:00+00:00",
                "end_time": "2026-01-01T11:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "attack_graph.json").write_text(
        json.dumps(
            {
                "graph_version": 1,
                "initial_facts": ["external_access"],
                "actions": {
                    "vuln-0001": {
                        "action_id": "vuln-0001",
                        "report_id": "vuln-0001",
                        "title": "Proofed SSRF",
                        "cwe": "CWE-918",
                        "severity": "high",
                        "preconditions": [],
                        "effects": ["ssrf", "internal_http"],
                        "judge_verdict": "accepted",
                        "proof_certificate_id": "proof-abc123",
                        "chain_ids": [],
                    }
                },
                "chains": [],
                "edges": [],
            }
        ),
        encoding="utf-8",
    )
    proofs_dir = run_dir / "proofs"
    proofs_dir.mkdir()
    (proofs_dir / "vuln-0001.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "certificate_id": "proof-abc123",
                "digest": "abc123",
                "generated_at": "2026-01-01T10:00:00+00:00",
                "report_id": "vuln-0001",
                "proof_status": "proven",
                "poc_kind": "shell",
                "criterion_type": "output_contains",
                "evidence_sha256": "deadbeef",
                "verification_evidence": {"status": "completed"},
            }
        ),
        encoding="utf-8",
    )
    return run_id, run_dir


def test_findings_include_judge_and_proof_fields(tmp_path: Path) -> None:
    run_id, _ = _write_run(tmp_path)
    client = TestClient(create_app())
    response = client.get(f"/api/scans/{run_id}/findings")
    assert response.status_code == 200
    findings = response.json()
    assert findings[0]["proof_status"] == "proven"
    assert findings[0]["judge_verdict"] == "accepted"
    assert findings[0]["proof_certificate_id"] == "proof-abc123"


def test_attack_graph_endpoint_from_disk(tmp_path: Path) -> None:
    run_id, _ = _write_run(tmp_path)
    client = TestClient(create_app())
    response = client.get(f"/api/scans/{run_id}/attack-graph")
    assert response.status_code == 200
    graph = response.json()
    assert graph["actions"]["vuln-0001"]["effects"] == ["ssrf", "internal_http"]


def test_attack_graph_endpoint_empty_for_run_without_graph(tmp_path: Path) -> None:
    run_id, run_dir = _write_run(tmp_path)
    (run_dir / "attack_graph.json").unlink()
    client = TestClient(create_app())
    response = client.get(f"/api/scans/{run_id}/attack-graph")
    assert response.status_code == 200
    assert response.json()["actions"] == {}
    assert response.json()["initial_facts"] == ["external_access"]


def test_attack_graph_endpoint_404_for_unknown_scan() -> None:
    client = TestClient(create_app())
    assert client.get("/api/scans/does-not-exist/attack-graph").status_code == 404


def test_proof_certificate_endpoint(tmp_path: Path) -> None:
    run_id, _ = _write_run(tmp_path)
    client = TestClient(create_app())
    response = client.get(f"/api/scans/{run_id}/proofs/vuln-0001")
    assert response.status_code == 200
    assert response.json()["certificate_id"] == "proof-abc123"
    assert response.json()["proof_status"] == "proven"


def test_proof_certificate_endpoint_rejects_missing_and_traversal(tmp_path: Path) -> None:
    run_id, _ = _write_run(tmp_path)
    client = TestClient(create_app())
    assert client.get(f"/api/scans/{run_id}/proofs/vuln-9999").status_code == 404
    assert client.get(f"/api/scans/{run_id}/proofs/..%2f..%2fsecret").status_code == 404


def test_loader_rejects_unsafe_proof_ids(tmp_path: Path) -> None:
    _, run_dir = _write_run(tmp_path)
    assert load_proof_certificate(run_dir, "vuln-0001") is not None
    assert load_proof_certificate(run_dir, "../vuln-0001") is None
    assert load_proof_certificate(run_dir, "vuln-0001/extra") is None
    assert load_proof_certificate(run_dir, "") is None


def test_loader_default_graph_and_markdown_fields(tmp_path: Path) -> None:
    _, run_dir = _write_run(tmp_path)
    parsed = parse_vuln_markdown(run_dir / "vulnerabilities" / "vuln-0001.md")
    assert parsed["proof_status"] == "proven"
    assert parsed["judge_verdict"] == "accepted"
    assert parsed["proof_certificate_id"] == "proof-abc123"
    empty_dir = run_dir / "empty-run"
    empty_dir.mkdir()
    assert load_attack_graph(empty_dir)["actions"] == {}
    assert load_attack_graph(empty_dir)["initial_facts"] == ["external_access"]
