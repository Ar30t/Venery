"""Tests for Lymer SARIF/CSV export (pure, no I/O)."""

from __future__ import annotations

import csv
import io

from lymer.export import to_csv, to_sarif
from lymer.schemas import Threat, ThreatModelResult


def _result() -> ThreatModelResult:
    return ThreatModelResult(
        name="Billing API",
        summary="s",
        threats=[
            Threat(
                stable_id="a1",
                title="SQL injection",
                component="API",
                stride="Tampering",
                description="raw SQL",
                severity="critical",
                cwe=["CWE-89"],
                owasp=["A03:2021"],
                mitigations=["parameterize queries"],
                penthound_testable=True,
            ),
            Threat(
                stable_id="b2",
                title="Verbose errors",
                component="API",
                stride="Information Disclosure",
                description="stack traces leak",
                severity="low",
            ),
        ],
    )


def test_sarif_structure_and_levels() -> None:
    log = to_sarif(_result())
    assert log["version"] == "2.1.0"
    run = log["runs"][0]
    assert run["tool"]["driver"]["name"] == "Lymer"
    results = run["results"]
    assert len(results) == 2
    # CWE-tagged threat -> ruleId is the CWE; critical -> error.
    sqli = next(r for r in results if r["properties"]["stableId"] == "a1")
    assert sqli["ruleId"] == "CWE-89"
    assert sqli["level"] == "error"
    loc = sqli["locations"][0]
    assert loc["logicalLocations"][0]["name"] == "API"
    # physicalLocation is required for GitHub code-scanning ingestion.
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == "API"
    # Untagged threat -> STRIDE rule; low -> note.
    verbose = next(r for r in results if r["properties"]["stableId"] == "b2")
    assert verbose["ruleId"] == "STRIDE-InformationDisclosure"
    assert verbose["level"] == "note"
    # Every ruleId is declared in the driver's rules.
    declared = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in results} <= declared


def test_csv_neutralizes_formula_injection() -> None:
    result = ThreatModelResult(
        name="X",
        summary="s",
        threats=[
            Threat(
                stable_id="z",
                title="=cmd|'/c calc'!A1",  # spreadsheet formula-injection attempt
                component="API",
                stride="Tampering",
                description="d",
            )
        ],
    )
    rows = list(csv.reader(io.StringIO(to_csv(result))))
    title = rows[1][3]
    assert title.startswith("'=")  # prefixed so Excel/Sheets won't execute it


def test_csv_guards_leading_whitespace_formula() -> None:
    result = ThreatModelResult(
        name="X",
        summary="s",
        threats=[
            Threat(
                stable_id="z",
                title="  =1+1",  # leading spaces then a formula char
                component="API",
                stride="Tampering",
                description="d",
            )
        ],
    )
    rows = list(csv.reader(io.StringIO(to_csv(result))))
    assert rows[1][3].startswith("'")  # neutralized despite the leading whitespace


def test_csv_has_header_and_one_row_per_threat() -> None:
    rows = list(csv.reader(io.StringIO(to_csv(_result()))))
    assert rows[0][:4] == ["severity", "stride", "component", "title"]
    assert len(rows) == 3  # header + 2 threats
    sqli = next(r for r in rows[1:] if r[3] == "SQL injection")
    assert sqli[0] == "critical"
    assert "CWE-89" in sqli
    assert sqli[10] == "yes"  # penthound_testable column
