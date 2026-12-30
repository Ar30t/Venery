"""Tests for the bundled threat-taxonomy allowlists (pure, no LLM)."""

from __future__ import annotations

from lymer.taxonomy import ATTACK, CAPEC, CWE, OWASP_2021, validate_refs


def test_validate_cwe_normalizes_filters_and_dedupes() -> None:
    assert validate_refs("cwe", ["CWE-89", "89", "cwe79"]) == ["CWE-89", "CWE-79"]
    assert validate_refs("cwe", ["CWE-99999"]) == []  # unknown dropped, never fabricated


def test_validate_attack_folds_subtechniques() -> None:
    assert validate_refs("attack", ["T1190.001", "t1078"]) == ["T1190", "T1078"]
    assert validate_refs("attack", ["T9999"]) == []


def test_validate_owasp_normalizes_variants() -> None:
    assert validate_refs("owasp", ["A03:2021", "A3", "3"]) == ["A03:2021"]
    assert validate_refs("owasp", ["A99:2021"]) == []


def test_validate_capec() -> None:
    assert validate_refs("capec", ["CAPEC-66", "66"]) == ["CAPEC-66"]


def test_validate_handles_zero_padding() -> None:
    assert validate_refs("cwe", ["CWE-079"]) == ["CWE-79"]
    assert validate_refs("capec", ["CAPEC-066"]) == ["CAPEC-66"]


def test_validate_ignores_stray_leading_numbers() -> None:
    # "Top10 A03" must map to A03, not A10 (the '10' from 'Top10').
    assert validate_refs("owasp", ["Top10 A03"]) == ["A03:2021"]
    # An OWASP API Top-10 ref must NOT be rewritten into a Web Top-10 id.
    assert validate_refs("owasp", ["API3:2023"]) == []


def test_validate_tolerates_junk_input() -> None:
    assert validate_refs("cwe", "not a list") == []  # type: ignore[arg-type]
    assert validate_refs("cwe", None) == []  # type: ignore[arg-type]
    assert validate_refs("cwe", ["", "???"]) == []
    assert validate_refs("bogus", ["CWE-89"]) == []  # unknown kind


def test_tables_are_well_formed() -> None:
    assert "A03:2021" in OWASP_2021
    assert len(OWASP_2021) == 10
    assert all(k.startswith("CWE-") for k in CWE)
    assert all(k.startswith("CAPEC-") for k in CAPEC)
    assert all(k.startswith("T") for k in ATTACK)
