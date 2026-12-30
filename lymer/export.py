"""Export a threat model to interop formats (deferred Phase-4 item).

SARIF 2.1.0 makes threats first-class in GitHub code scanning / any SARIF viewer;
CSV drops into spreadsheets and ticketing. Both are pure functions over a
:class:`ThreatModelResult` (unit-tested, no I/O), so the API layer just serializes.
"""

from __future__ import annotations

import csv
import io
from typing import TYPE_CHECKING, Any

from lymer.taxonomy import CWE as CWE_NAMES


if TYPE_CHECKING:
    from lymer.schemas import Threat, ThreatModelResult


# SARIF result levels: error (act now), warning, note (informational).
_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _rule_for(threat: Threat) -> tuple[str, str]:
    """A stable (ruleId, name) for a threat — its first CWE if tagged, else STRIDE."""
    if threat.cwe:
        rid = threat.cwe[0]
        return rid, CWE_NAMES.get(rid, rid)
    return f"STRIDE-{threat.stride.replace(' ', '')}", f"STRIDE: {threat.stride}"


def to_sarif(result: ThreatModelResult) -> dict[str, Any]:
    """Render a threat model as a SARIF 2.1.0 log (one result per threat)."""
    rules: dict[str, str] = {}
    results: list[dict[str, Any]] = []
    for t in result.threats:
        rid, rname = _rule_for(t)
        rules.setdefault(rid, rname)
        text = t.title
        if t.description:
            text += f" — {t.description}"
        if t.attack_scenario:
            text += f" Attack scenario: {t.attack_scenario}"
        results.append(
            {
                "ruleId": rid,
                "level": _SARIF_LEVEL.get(t.severity, "warning"),
                "message": {"text": text},
                # Design-level threats have no file/line; anchor each to its component
                # as a synthetic artifact so GitHub code scanning still ingests/groups
                # them (it requires a physicalLocation), plus a logical location.
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": t.component or "system"},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [{"name": t.component or "system", "kind": "module"}],
                    }
                ],
                "properties": {
                    "stableId": t.stable_id,
                    "stride": t.stride,
                    "severity": t.severity,
                    "likelihood": t.likelihood,
                    "impact": t.impact,
                    "cwe": t.cwe,
                    "capec": t.capec,
                    "attack": t.attack,
                    "owasp": t.owasp,
                    "penthoundTestable": t.penthound_testable,
                    "mitigations": t.mitigations,
                },
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Lymer",
                        "rules": [
                            {"id": rid, "name": name, "shortDescription": {"text": name}}
                            for rid, name in rules.items()
                        ],
                    }
                },
                "results": results,
            }
        ],
    }


_CSV_COLUMNS = [
    "severity",
    "stride",
    "component",
    "title",
    "likelihood",
    "impact",
    "cwe",
    "capec",
    "attack",
    "owasp",
    "penthound_testable",
    "description",
    "mitigations",
]


def _csv_safe(value: str) -> str:
    """Neutralize CSV/spreadsheet formula injection: titles/descriptions come from
    LLM/user input, and a cell starting with = + - @ executes as a formula in
    Excel/Sheets. Prefix risky cells with a single quote (the standard fix). Guards
    leading whitespace/newlines too (Excel strips them before parsing the formula)."""
    if not value:
        return value
    if value[0] in ("\t", "\r", "\n"):
        return "'" + value
    if value.lstrip()[:1] in ("=", "+", "-", "@"):
        return "'" + value
    return value


def to_csv(result: ThreatModelResult) -> str:
    """Render the threat register as CSV (one row per threat, severity-sorted)."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(_CSV_COLUMNS)
    for t in result.threats:
        writer.writerow(
            [
                t.severity,
                t.stride,
                _csv_safe(t.component),
                _csv_safe(t.title),
                t.likelihood,
                t.impact,
                ";".join(t.cwe),
                ";".join(t.capec),
                ";".join(t.attack),
                ";".join(t.owasp),
                "yes" if t.penthound_testable else "no",
                _csv_safe(t.description),
                _csv_safe(" | ".join(t.mitigations)),
            ]
        )
    return out.getvalue()
