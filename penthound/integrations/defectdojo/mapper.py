"""Map Penthound vulnerability reports to DefectDojo Generic Findings / Finding API."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any


_SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}

# DefectDojo Finding.numerical_severity (see Finding.get_numerical_severity)
_NUMERICAL_SEVERITY_MAP = {
    "Critical": "S0",
    "High": "S1",
    "Medium": "S2",
    "Low": "S3",
    "Info": "S4",
}

_CVSS_METRIC_ORDER = (
    "attack_vector",
    "attack_complexity",
    "privileges_required",
    "user_interaction",
    "scope",
    "confidentiality",
    "integrity",
    "availability",
)

_CVSS_ABBREV = {
    "attack_vector": "AV",
    "attack_complexity": "AC",
    "privileges_required": "PR",
    "user_interaction": "UI",
    "scope": "S",
    "confidentiality": "C",
    "integrity": "I",
    "availability": "A",
}

# DefectDojo Finding / import-scan field limits (see dojo/models.py).
_DD_LIMIT_TITLE = 511
_DD_LIMIT_VARCHAR = 500
_DD_LIMIT_FILE_PATH = 4000
_DD_LIMIT_CVE = 50
_TRUNCATION_SUFFIX = "…"


def truncate_for_defectdojo(text: str | None, max_len: int) -> str | None:
    """Trim text to DefectDojo CharField limits, preserving a trailing ellipsis."""
    if text is None:
        return None
    value = str(text).strip()
    if len(value) <= max_len:
        return value
    trim = max_len - len(_TRUNCATION_SUFFIX)
    if trim < 1:
        return _TRUNCATION_SUFFIX[:max_len]
    return f"{value[:trim]}{_TRUNCATION_SUFFIX}"


def _prepend_steps_section(steps: str | None, heading: str, body: str) -> str:
    section = f"## {heading}\n\n{body.strip()}"
    if steps:
        return f"{section}\n\n{steps}"
    return section


def apply_defectdojo_field_limits(finding: dict[str, Any]) -> dict[str, Any]:
    """Enforce DefectDojo column limits; preserve truncated text in steps_to_reproduce."""
    limited = dict(finding)

    for key in (
        "unique_id_from_tool",
        "vuln_id_from_tool",
        "sast_source_object",
        "sast_sink_object",
        "component_name",
    ):
        if key in limited and isinstance(limited[key], str):
            limited[key] = truncate_for_defectdojo(limited[key], _DD_LIMIT_VARCHAR)

    if isinstance(limited.get("title"), str):
        limited["title"] = (
            truncate_for_defectdojo(limited["title"], _DD_LIMIT_TITLE) or "Untitled finding"
        )

    if isinstance(limited.get("file_path"), str):
        limited["file_path"] = truncate_for_defectdojo(limited["file_path"], _DD_LIMIT_FILE_PATH)

    if isinstance(limited.get("cve"), str):
        limited["cve"] = truncate_for_defectdojo(limited["cve"], _DD_LIMIT_CVE)

    steps = limited.get("steps_to_reproduce")
    steps_text = steps if isinstance(steps, str) else None

    for field, heading in (
        ("description", "Full description"),
        ("impact", "Full impact"),
        ("mitigation", "Full mitigation"),
    ):
        raw = limited.get(field)
        if not isinstance(raw, str):
            continue
        truncated = truncate_for_defectdojo(raw, _DD_LIMIT_VARCHAR)
        if truncated != raw:
            steps_text = _prepend_steps_section(steps_text, heading, raw)
        limited[field] = truncated

    if steps_text is not None:
        limited["steps_to_reproduce"] = steps_text

    return limited


def normalize_severity(severity: str) -> str:
    key = (severity or "info").strip().lower()
    return _SEVERITY_MAP.get(key, "Info")


def numerical_severity(severity: str) -> str:
    """Map display severity to DefectDojo numerical_severity (S0–S4)."""
    return _NUMERICAL_SEVERITY_MAP.get(normalize_severity(severity), "S4")


def normalize_cwe(cwe: str | None) -> int | None:
    if not cwe or not str(cwe).strip():
        return None
    raw = str(cwe).strip().upper()
    match = re.search(r"CWE-?(\d+)", raw)
    if match:
        return int(match.group(1))
    if raw.isdigit():
        return int(raw)
    return None


def _parse_report_date(timestamp: str | None) -> str:
    if not timestamp:
        return datetime.now(UTC).strftime("%Y-%m-%d")
    raw = timestamp.strip()
    for fmt in ("%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(raw, fmt).strftime("%Y-%m-%d")  # noqa: DTZ007
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).strftime("%Y-%m-%d")
    except ValueError:
        return datetime.now(UTC).strftime("%Y-%m-%d")


def build_cvss_vector(breakdown: dict[str, str] | None) -> str | None:
    if not breakdown:
        return None
    parts: list[str] = []
    for key in _CVSS_METRIC_ORDER:
        value = breakdown.get(key)
        if not value:
            return None
        abbrev = _CVSS_ABBREV[key]
        parts.append(f"{abbrev}:{value}")
    return f"CVSS:3.1/{'/'.join(parts)}"


def build_target_path(
    target: str | None,
    endpoint: str | None,
    method: str | None,
) -> str | None:
    parts: list[str] = []
    if method:
        parts.append(method.strip().upper())
    if target:
        parts.append(target.strip())
    if endpoint:
        ep = endpoint.strip()
        if target and ep.startswith(("http://", "https://")):
            parts = [method.strip().upper() if method else "", ep]
        elif target and not ep.startswith("/"):
            parts.append(f"/{ep}")
        else:
            parts.append(ep)
    path = " ".join(p for p in parts if p).strip()
    return path or None


def build_steps_to_reproduce(
    report: dict[str, Any],
    *,
    redact_poc: bool = False,
) -> str | None:
    sections: list[str] = []
    if report.get("technical_analysis"):
        sections.append(f"## Technical Analysis\n\n{report['technical_analysis']}")
    if report.get("poc_description"):
        sections.append(f"## Proof of Concept\n\n{report['poc_description']}")
    if report.get("poc_script_code") and not redact_poc:
        sections.append(f"## PoC Script\n\n```\n{report['poc_script_code']}\n```")
    elif report.get("poc_script_code") and redact_poc:
        sections.append("## PoC Script\n\n[redacted]")

    evidence = report.get("verification_evidence")
    if isinstance(evidence, dict) and evidence:
        lines = ["## PoC Verification Evidence", ""]
        verified = report.get("verified", False)
        lines.append(f"Machine-verified: **{'yes' if verified else 'no'}**")
        for key in ("status", "reason", "executor", "exit_code"):
            value = evidence.get(key)
            if value is not None and value != "":
                lines.append(f"- {key}: {value}")
        if evidence.get("stdout"):
            lines.extend(["", "Stdout:", "```", str(evidence["stdout"]), "```"])
        if evidence.get("stderr"):
            lines.extend(["", "Stderr:", "```", str(evidence["stderr"]), "```"])
        sections.append("\n".join(lines))

    return "\n\n".join(sections) if sections else None


def _append_extra_code_locations(
    description: str,
    code_locations: list[dict[str, Any]],
) -> str:
    if len(code_locations) <= 1:
        return description
    lines = ["\n\n## Additional code locations\n"]
    for loc in code_locations[1:]:
        file_path = loc.get("file", "unknown")
        start = loc.get("start_line", "?")
        end = loc.get("end_line", start)
        lines.append(f"- `{file_path}` lines {start}-{end}")
    return description + "\n".join(lines)


def report_to_finding(
    report: dict[str, Any],
    *,
    test_id: int,
    redact_poc: bool = False,
    found_by: list[int] | None = None,
) -> dict[str, Any]:
    """Build a DefectDojo Finding API POST body."""
    title = (report.get("title") or "Untitled finding").strip()
    description = (report.get("description") or title).strip()
    severity = normalize_severity(str(report.get("severity", "info")))

    finding: dict[str, Any] = {
        "test": test_id,
        "title": title,
        "description": description,
        "severity": severity,
        "numerical_severity": numerical_severity(severity),
        "active": True,
        "verified": bool(report.get("verified", False)),
        "date": _parse_report_date(report.get("timestamp")),
    }

    if found_by:
        finding["found_by"] = found_by

    if report.get("id"):
        uid = str(report["id"])
        finding["unique_id_from_tool"] = uid
        finding["vuln_id_from_tool"] = uid

    if report.get("impact"):
        finding["impact"] = str(report["impact"]).strip()

    if report.get("remediation_steps"):
        finding["mitigation"] = str(report["remediation_steps"]).strip()

    steps = build_steps_to_reproduce(report, redact_poc=redact_poc)
    if steps:
        finding["steps_to_reproduce"] = steps

    if report.get("cvss") is not None:
        try:
            finding["cvssv3_score"] = float(report["cvss"])
        except (TypeError, ValueError):
            pass

    cvss_vector = build_cvss_vector(report.get("cvss_breakdown"))
    if cvss_vector:
        finding["cvssv3"] = cvss_vector

    if report.get("cve"):
        finding["cve"] = str(report["cve"]).strip()

    cwe_id = normalize_cwe(report.get("cwe"))
    if cwe_id is not None:
        finding["cwe"] = cwe_id

    target_path = build_target_path(
        report.get("target"),
        report.get("endpoint"),
        report.get("method"),
    )
    if target_path:
        finding["file_path"] = target_path

    code_locations = report.get("code_locations")
    if code_locations and isinstance(code_locations, list) and code_locations:
        first = code_locations[0]
        if first.get("file"):
            finding["file_path"] = str(first["file"])
        if first.get("start_line") is not None:
            finding["line"] = int(first["start_line"])
        if first.get("snippet"):
            finding["sast_source_object"] = str(first["snippet"])
        finding["description"] = _append_extra_code_locations(
            finding["description"],
            code_locations,
        )

    if target_path and "file_path" not in finding:
        finding["file_path"] = target_path
    elif target_path and finding.get("file_path") != target_path:
        finding["description"] = (f"{finding['description']}\n\n**Target:** {target_path}").strip()

    return apply_defectdojo_field_limits(finding)


def report_to_generic_finding(
    report: dict[str, Any],
    *,
    redact_poc: bool = False,
) -> dict[str, Any]:
    """Build one entry for Generic Findings Import JSON (no test FK).

    Omits ``found_by`` — import-scan assigns test type from multipart form fields.
    """
    body = report_to_finding(report, test_id=0, redact_poc=redact_poc)
    body.pop("test", None)
    body.pop("found_by", None)
    return body


def reports_to_batch_json(
    reports: list[dict[str, Any]],
    *,
    redact_poc: bool = False,
) -> dict[str, list[dict[str, Any]]]:
    return {
        "findings": [report_to_generic_finding(r, redact_poc=redact_poc) for r in reports],
    }
