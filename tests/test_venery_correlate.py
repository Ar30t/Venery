"""Tests for predicted/confirmed finding correlation."""

from __future__ import annotations

from venery.correlate import correlate, keywords
from venery.models import Finding


def _f(title: str, *, category: str = "", description: str = "") -> Finding:
    return Finding(id=title, title=title, category=category, description=description)


def test_keywords_extracts_known_classes() -> None:
    assert "sql" in keywords("SQL Injection in login")
    assert "injection" in keywords("SQL Injection in login")
    assert keywords("a benign sentence") == set()


def test_correlate_matches_on_shared_keyword() -> None:
    predicted = [
        _f("Tampering via SQL injection", category="Tampering"),
        _f("Spoofing of admin user", category="Spoofing"),
    ]
    confirmed = [_f("SQL injection in /login", description="union-based")]
    matched = correlate(predicted, confirmed)
    assert matched == ["Tampering via SQL injection"]


def test_correlate_returns_empty_without_overlap() -> None:
    predicted = [_f("Info disclosure of config", category="Information Disclosure")]
    confirmed = [_f("Open redirect on /go")]
    assert correlate(predicted, confirmed) == []


def test_correlate_empty_inputs() -> None:
    assert correlate([], []) == []
    assert correlate([_f("SQL injection")], []) == []


def test_correlate_matches_on_shared_stable_id() -> None:
    # No keyword overlap, but the shared stable_id joins predicted -> confirmed.
    predicted = [Finding(id="p1", title="register entry", stable_id="abc123")]
    confirmed = [Finding(id="c1", title="totally unrelated words", stable_id="abc123")]
    assert correlate(predicted, confirmed) == ["p1"]


def test_correlate_matches_on_cwe_endpoint_join() -> None:
    # Same CWE + endpoint (case-insensitive) correlates without keyword overlap.
    predicted = [Finding(id="p1", title="threat", metadata={"cwe": "CWE-89", "endpoint": "/login"})]
    confirmed = [
        Finding(id="c1", title="finding", metadata={"cwe": "cwe-89", "endpoint": "/LOGIN"})
    ]
    assert correlate(predicted, confirmed) == ["p1"]


def test_correlate_no_join_no_keyword_is_empty() -> None:
    predicted = [Finding(id="p1", title="threat", metadata={"cwe": "CWE-89", "endpoint": "/a"})]
    confirmed = [Finding(id="c1", title="finding", metadata={"cwe": "CWE-79", "endpoint": "/b"})]
    assert correlate(predicted, confirmed) == []
