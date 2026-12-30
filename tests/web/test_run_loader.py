from pathlib import Path

import pytest

from penthound.web.services.run_loader import (
    load_agents_snapshot,
    load_findings,
    load_run_summary,
    load_scan_events,
    parse_vuln_markdown,
)


@pytest.fixture
def sample_run_dir(tmp_path: Path) -> Path:
    run_dir = tmp_path / "example-com_abcd"
    vuln_dir = run_dir / "vulnerabilities"
    vuln_dir.mkdir(parents=True)

    md_content = """# Test XSS Vulnerability

**ID:** vuln-0001
**Severity:** HIGH
**Found:** 2026-05-26 10:00:00 UTC
**Target:** https://example.com
**CWE:** CWE-79
**CVSS:** 7.5

## Description

Reflected XSS in search parameter.

## Impact

Session hijacking possible.

## Remediation

Encode output.
"""
    (vuln_dir / "vuln-0001.md").write_text(md_content, encoding="utf-8")

    csv_content = (
        "id,title,severity,timestamp,file\n"
        "vuln-0001,Test XSS Vulnerability,HIGH,2026-05-26 10:00:00 UTC,"
        "vulnerabilities/vuln-0001.md\n"
    )
    (run_dir / "vulnerabilities.csv").write_text(csv_content, encoding="utf-8")
    (run_dir / "penetration_test_report.md").write_text("# Report\n\nDone.", encoding="utf-8")
    return run_dir


def test_parse_vuln_markdown_with_verification(sample_run_dir: Path) -> None:
    md_path = sample_run_dir / "vulnerabilities" / "vuln-0002.md"
    md_path.write_text(
        """# Verified Finding

**ID:** vuln-0002
**Severity:** MEDIUM
**Found:** 2026-05-26 11:00:00 UTC
**Verified:** true

## Description

Verified XSS.

## PoC Verification Evidence

- **Status:** completed
- **Exit Code:** 0

**Stdout:**

```
exploit ok
```
""",
        encoding="utf-8",
    )
    report = parse_vuln_markdown(md_path)

    assert report["verified"] is True
    assert report["verification_evidence"]["status"] == "completed"
    assert report["verification_evidence"]["exit_code"] == "0"
    assert "exploit ok" in report["verification_evidence"]["stdout"]


def test_parse_vuln_markdown(sample_run_dir: Path) -> None:
    md_path = sample_run_dir / "vulnerabilities" / "vuln-0001.md"
    report = parse_vuln_markdown(md_path)

    assert report["id"] == "vuln-0001"
    assert report["title"] == "Test XSS Vulnerability"
    assert report["severity"] == "high"
    assert report["cvss"] == 7.5
    assert report["cwe"] == "CWE-79"
    assert report["target"] == "https://example.com"
    assert "Reflected XSS" in report["description"]
    assert "Session hijacking" in report["impact"]
    assert "Encode output" in report["remediation_steps"]
    assert report["verified"] is False


def test_load_findings_from_csv_and_markdown(sample_run_dir: Path) -> None:
    findings = load_findings(sample_run_dir)

    assert len(findings) == 1
    assert findings[0]["title"] == "Test XSS Vulnerability"
    assert findings[0]["severity"] == "high"
    assert "Reflected XSS" in findings[0]["description"]


def test_load_run_summary_infers_completed(sample_run_dir: Path) -> None:
    summary = load_run_summary(sample_run_dir, detailed=True)

    assert summary["id"] == "example-com_abcd"
    assert summary["status"] == "completed"
    assert summary["finding_count"] == 1
    assert "Report" in summary.get("report_preview", "")


def test_load_run_summary_from_metadata(sample_run_dir: Path) -> None:
    import json

    metadata = {
        "run_id": "example-com_abcd",
        "run_name": "example-com_abcd",
        "status": "failed",
        "start_time": "2026-05-26T09:00:00+00:00",
        "end_time": "2026-05-26T11:00:00+00:00",
        "error": "LLM timeout",
        "scan_config": {"targets": []},
        "stats": {"total_tokens": 1000},
    }
    (sample_run_dir / "run_metadata.json").write_text(
        json.dumps(metadata), encoding="utf-8"
    )

    summary = load_run_summary(sample_run_dir, detailed=True)

    assert summary["status"] == "failed"
    assert summary["error"] == "LLM timeout"
    assert summary["start_time"] == "2026-05-26T09:00:00+00:00"
    assert summary["stats"]["total_tokens"] == 1000


def test_load_agents_snapshot(sample_run_dir: Path) -> None:
    import json

    agents = {
        "root-1": {
            "id": "root-1",
            "name": "Root",
            "status": "completed",
            "parent_id": None,
        }
    }
    (sample_run_dir / "agents_snapshot.json").write_text(
        json.dumps({"agents": agents}), encoding="utf-8"
    )

    result = load_agents_snapshot(sample_run_dir)
    assert "root-1" in result["agents"]
    assert result["agents"]["root-1"]["name"] == "Root"


def test_load_scan_events(sample_run_dir: Path) -> None:
    events_path = sample_run_dir / "scan_events.jsonl"
    events_path.write_text(
        '{"type": "run.started", "scan_id": "example-com_abcd", "timestamp": "2026-05-26T10:00:00Z"}\n'
        '{"type": "finding.created", "scan_id": "example-com_abcd", "payload": {"report": {"title": "XSS"}}}\n',
        encoding="utf-8",
    )

    events = load_scan_events(sample_run_dir)
    assert len(events) == 2
    assert events[0]["type"] == "run.started"
    assert events[1]["payload"]["report"]["title"] == "XSS"
