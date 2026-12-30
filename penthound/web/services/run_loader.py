"""Load historical scan artifacts from penthound_runs/<run_id>/ on disk."""

from __future__ import annotations

import csv
import json
import logging
import re
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)

_RUNS_DIR = Path("penthound_runs")
_METADATA_FILE = "run_metadata.json"
_AGENTS_FILE = "agents_snapshot.json"
_SCAN_EVENTS_FILE = "scan_events.jsonl"
_TELEMETRY_EVENTS_FILE = "events.jsonl"
_FINAL_REPORT = "penetration_test_report.md"
_VULN_CSV = "vulnerabilities.csv"
_ATTACK_GRAPH_FILE = "attack_graph.json"
_PROOFS_DIR = "proofs"
_SAFE_ID = re.compile(r"^[A-Za-z0-9_-]+$")

_SECTION_HEADERS = {
    "description": "## Description",
    "impact": "## Impact",
    "technical_analysis": "## Technical Analysis",
    "proof_of_concept": "## Proof of Concept",
    "code_analysis": "## Code Analysis",
    "remediation": "## Remediation",
}

_METADATA_LINE = re.compile(r"^\*\*(?P<label>[^:]+):\*\*\s*(?P<value>.+)$")


def get_run_dir(scan_id: str) -> Path | None:
    run_dir = _RUNS_DIR / scan_id
    return run_dir if run_dir.is_dir() else None


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        logger.debug("Failed to read JSON from %s", path, exc_info=True)
        return None
    return data if isinstance(data, dict) else None


def _parse_section(content: str, header: str) -> str | None:
    idx = content.find(header)
    if idx < 0:
        return None
    start = idx + len(header)
    rest = content[start:].lstrip("\n")
    next_header = re.search(r"\n## ", rest)
    section = rest[: next_header.start()] if next_header else rest
    text = section.strip()
    return text or None


def _parse_verification_evidence(section: str) -> dict[str, Any]:
    evidence: dict[str, Any] = {}
    metadata_line = re.compile(r"^- \*\*(?P<label>[^:]+):\*\* (?P<value>.+)$")
    for line in section.splitlines():
        match = metadata_line.match(line.strip())
        if match:
            key = match.group("label").strip().lower().replace(" ", "_")
            evidence[key] = match.group("value").strip()
            continue
        if line.strip().startswith("- ") and ":" in line:
            key, value = line.strip()[2:].split(":", 1)
            evidence[key.strip().lower().replace(" ", "_")] = value.strip()

    stdout_match = re.search(
        r"\*\*Stdout:\*\*\s*```\s*\n(.*?)\n```",
        section,
        re.DOTALL,
    )
    if stdout_match:
        evidence["stdout"] = stdout_match.group(1).strip()

    stderr_match = re.search(
        r"\*\*Stderr:\*\*\s*```\s*\n(.*?)\n```",
        section,
        re.DOTALL,
    )
    if stderr_match:
        evidence["stderr"] = stderr_match.group(1).strip()

    return evidence


def parse_vuln_markdown(path: Path) -> dict[str, Any]:
    """Parse a vulnerability markdown file into a report dict."""
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()

    title = ""
    if lines and lines[0].startswith("# "):
        title = lines[0][2:].strip()

    report: dict[str, Any] = {"title": title}
    metadata_end = 0

    for i, line in enumerate(lines[1:], start=1):
        if line.startswith("## "):
            metadata_end = i
            break
        match = _METADATA_LINE.match(line.strip())
        if not match:
            continue
        label = match.group("label").strip().lower()
        value = match.group("value").strip()
        if label == "id":
            report["id"] = value
        elif label == "severity":
            report["severity"] = value.lower()
        elif label == "found":
            report["timestamp"] = value
        elif label == "target":
            report["target"] = value
        elif label == "endpoint":
            report["endpoint"] = value
        elif label == "method":
            report["method"] = value
        elif label == "cve":
            report["cve"] = value
        elif label == "cwe":
            report["cwe"] = value
        elif label == "cvss":
            try:
                report["cvss"] = float(value)
            except ValueError:
                report["cvss"] = value
        elif label == "verified":
            report["verified"] = value.strip().lower() in ("true", "yes", "1")
        elif label == "proof status":
            report["proof_status"] = value.strip().lower()
        elif label == "judge verdict":
            report["judge_verdict"] = value.strip().lower()
        elif label == "proof certificate":
            report["proof_certificate_id"] = value.strip()

    body = "\n".join(lines[metadata_end:]) if metadata_end else text

    description = _parse_section(body, _SECTION_HEADERS["description"])
    if description:
        report["description"] = description

    impact = _parse_section(body, _SECTION_HEADERS["impact"])
    if impact:
        report["impact"] = impact

    technical = _parse_section(body, _SECTION_HEADERS["technical_analysis"])
    if technical:
        report["technical_analysis"] = technical

    poc = _parse_section(body, _SECTION_HEADERS["proof_of_concept"])
    if poc:
        report["poc_description"] = poc

    remediation = _parse_section(body, _SECTION_HEADERS["remediation"])
    if remediation:
        report["remediation_steps"] = remediation

    verification = _parse_section(body, "## PoC Verification Evidence")
    if verification:
        report["verification_evidence"] = _parse_verification_evidence(verification)

    if "verified" not in report:
        report["verified"] = False

    if "id" not in report:
        report["id"] = path.stem
    if "severity" not in report:
        report["severity"] = "info"
    report["file"] = str(path)

    return report


def load_findings(run_dir: Path) -> list[dict[str, Any]]:
    """Load findings from vulnerabilities.csv and/or vuln markdown files."""
    vuln_dir = run_dir / "vulnerabilities"
    csv_path = run_dir / _VULN_CSV
    findings: list[dict[str, Any]] = []

    if csv_path.exists():
        with csv_path.open(encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                report_id = row.get("id", "").strip()
                if not report_id:
                    continue
                report: dict[str, Any] = {
                    "id": report_id,
                    "title": row.get("title", "").strip(),
                    "severity": row.get("severity", "info").lower().strip(),
                    "timestamp": row.get("timestamp", "").strip(),
                }
                file_rel = row.get("file", "").strip()
                md_path = run_dir / file_rel if file_rel else vuln_dir / f"{report_id}.md"
                if md_path.exists():
                    parsed = parse_vuln_markdown(md_path)
                    for key, value in parsed.items():
                        if (
                            key not in report
                            or not report.get(key)
                            or key in ("description", "impact", "technical_analysis")
                        ):
                            report[key] = value
                else:
                    report["file"] = str(md_path)
                findings.append(report)
        # A header-only / truncated CSV must not shadow real vuln-*.md files:
        # only treat the CSV as authoritative when it actually parsed rows.
        if findings:
            return findings

    if not vuln_dir.exists():
        return []

    for md_path in sorted(vuln_dir.glob("vuln-*.md")):
        findings.append(parse_vuln_markdown(md_path))

    return findings


def _infer_status(run_dir: Path) -> str:
    metadata = _read_json(run_dir / _METADATA_FILE)
    if metadata and metadata.get("status"):
        return str(metadata["status"])

    if (run_dir / _FINAL_REPORT).exists():
        return "completed"
    return "unknown"


def load_run_metadata(run_dir: Path) -> dict[str, Any] | None:
    return _read_json(run_dir / _METADATA_FILE)


def _load_prior_validation_counts(run_dir: Path) -> tuple[int, int]:
    snapshot_path = run_dir / "prior_findings_snapshot.json"
    validations_path = run_dir / "prior_validations.json"
    prior_count = 0
    validated_count = 0

    if snapshot_path.exists():
        try:
            data = json.loads(snapshot_path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                prior_count = len(data)
        except (OSError, json.JSONDecodeError):
            logger.debug("Failed to read prior_findings_snapshot for summary", exc_info=True)

    if validations_path.exists():
        try:
            data = json.loads(validations_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                validated_count = len(data)
        except (OSError, json.JSONDecodeError):
            logger.debug("Failed to read prior_validations for summary", exc_info=True)

    return prior_count, validated_count


def _apply_lineage_fields(
    summary: dict[str, Any], metadata: dict[str, Any] | None, run_dir: Path
) -> None:
    if not metadata:
        return

    scan_config = metadata.get("scan_config") or {}
    parent_run_id = metadata.get("parent_run_id") or scan_config.get("parent_run_id")
    is_rerun = bool(metadata.get("rerun") or scan_config.get("rerun"))

    if parent_run_id:
        summary["parent_run_id"] = str(parent_run_id)
    if is_rerun:
        summary["rerun"] = True
        prior_count, validated_count = _load_prior_validation_counts(run_dir)
        if prior_count:
            summary["prior_finding_count"] = prior_count
            summary["prior_validated_count"] = validated_count


def load_run_summary(run_dir: Path, *, detailed: bool = False) -> dict[str, Any]:
    """Build a scan summary dict from disk artifacts."""
    run_name = run_dir.name
    metadata = _read_json(run_dir / _METADATA_FILE)
    findings = load_findings(run_dir)
    finding_count = len(findings)

    if metadata:
        summary: dict[str, Any] = {
            "id": metadata.get("run_id") or metadata.get("run_name") or run_name,
            "run_name": metadata.get("run_name") or run_name,
            "status": metadata.get("status") or _infer_status(run_dir),
            "start_time": metadata.get("start_time"),
            "end_time": metadata.get("end_time"),
            "finding_count": finding_count,
            "error": metadata.get("error"),
        }
        if detailed:
            if metadata.get("scan_config"):
                summary["scan_config"] = metadata["scan_config"]
            if metadata.get("stats"):
                summary["stats"] = metadata["stats"]
            dd_errors = metadata.get("defectdojo_errors")
            if dd_errors:
                summary["defectdojo_errors"] = dd_errors
    else:
        summary = {
            "id": run_name,
            "run_name": run_name,
            "status": _infer_status(run_dir),
            "finding_count": finding_count,
        }
        if findings:
            timestamps = [f.get("timestamp") for f in findings if f.get("timestamp")]
            if timestamps:
                summary["start_time"] = min(timestamps)
                summary["end_time"] = max(timestamps)

    _apply_lineage_fields(summary, metadata, run_dir)

    if detailed:
        report_path = run_dir / _FINAL_REPORT
        if report_path.exists():
            summary["report_preview"] = report_path.read_text(encoding="utf-8")[:2000]

    return summary


def load_attack_graph(run_dir: Path) -> dict[str, Any]:
    """Load the proof-backed attack graph artifact, returning an empty graph shape."""
    empty: dict[str, Any] = {
        "graph_version": 1,
        "initial_facts": ["external_access"],
        "actions": {},
        "chains": [],
        "edges": [],
    }
    path = run_dir / _ATTACK_GRAPH_FILE
    if not path.exists():
        return empty
    data = _read_json(path)
    return data if data else empty


def load_proof_certificate(run_dir: Path, report_id: str) -> dict[str, Any] | None:
    """Load ``proofs/<report_id>.json`` safely (report id must be a simple filename)."""
    if not report_id or not _SAFE_ID.match(report_id):
        return None
    path = run_dir / _PROOFS_DIR / f"{report_id}.json"
    if not path.exists():
        return None
    return _read_json(path)


def load_agents_snapshot(run_dir: Path) -> dict[str, Any]:
    """Load agents snapshot from disk."""
    path = run_dir / _AGENTS_FILE
    if not path.exists():
        return {"agents": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        logger.debug("Failed to read agents snapshot from %s", path, exc_info=True)
        return {"agents": {}}
    if isinstance(data, dict) and "agents" in data:
        return {"agents": data["agents"]}
    if isinstance(data, dict):
        return {"agents": data}
    return {"agents": {}}


def _adapt_telemetry_event(record: dict[str, Any]) -> dict[str, Any] | None:
    event_type = record.get("event_type") or record.get("type")
    if not event_type:
        return None
    return {
        "type": event_type,
        "scan_id": record.get("run_id"),
        "timestamp": record.get("timestamp"),
        "actor": record.get("actor"),
        "payload": record.get("payload"),
        "status": record.get("status"),
    }


def _load_jsonl_events(path: Path, adapter: bool = False) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    events: list[dict[str, Any]] = []
    try:
        with path.open(encoding="utf-8") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(record, dict):
                    continue
                if adapter:
                    adapted = _adapt_telemetry_event(record)
                    if adapted:
                        events.append(adapted)
                else:
                    events.append(record)
    except OSError:
        logger.debug("Failed to read events from %s", path, exc_info=True)
    return events


def load_scan_events(run_dir: Path) -> list[dict[str, Any]]:
    """Load persisted web events, falling back to telemetry events.jsonl."""
    scan_events_path = run_dir / _SCAN_EVENTS_FILE
    events = _load_jsonl_events(scan_events_path)
    if events:
        return events

    telemetry_path = run_dir / _TELEMETRY_EVENTS_FILE
    return _load_jsonl_events(telemetry_path, adapter=True)


def is_scan_active(status: str) -> bool:
    return status in ("pending", "starting", "running")


def append_scan_event(run_dir: Path, event: dict[str, Any]) -> None:
    """Append a web event to scan_events.jsonl."""
    from penthound.telemetry.utils import append_jsonl_record

    path = run_dir / _SCAN_EVENTS_FILE
    append_jsonl_record(path, event)
