"""Tests for DefectDojo integration."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from penthound.integrations.defectdojo.flags import (
    defectdojo_push_mode,
    is_defectdojo_configured,
    is_defectdojo_enabled,
    should_push_batch,
    should_push_realtime,
    should_redact_poc,
)
from penthound.integrations.defectdojo.mapper import (
    build_cvss_vector,
    normalize_cwe,
    normalize_severity,
    numerical_severity,
    report_to_finding,
    report_to_generic_finding,
    reports_to_batch_json,
    truncate_for_defectdojo,
)
from penthound.telemetry.tracer import Tracer


@pytest.fixture(autouse=True)
def _reset_defectdojo_client_cache() -> None:
    from penthound.integrations.defectdojo.client import reset_client_cache

    reset_client_cache()
    yield
    reset_client_cache()


@pytest.fixture
def sample_report() -> dict[str, Any]:
    return {
        "id": "vuln-0001",
        "title": "SQL Injection",
        "severity": "high",
        "description": "User input is not sanitized.",
        "impact": "Data breach possible.",
        "target": "https://app.example.com",
        "endpoint": "/api/login",
        "method": "POST",
        "remediation_steps": "Use parameterized queries.",
        "technical_analysis": "Observed error-based SQLi.",
        "poc_description": "Send ' OR 1=1--",
        "poc_script_code": "curl -X POST ...",
        "cvss": 8.1,
        "cvss_breakdown": {
            "attack_vector": "N",
            "attack_complexity": "L",
            "privileges_required": "N",
            "user_interaction": "N",
            "scope": "U",
            "confidentiality": "H",
            "integrity": "H",
            "availability": "N",
        },
        "cve": "CVE-2024-0001",
        "cwe": "CWE-89",
        "timestamp": "2026-05-20 12:00:00 UTC",
        "code_locations": [
            {"file": "src/auth.py", "start_line": 42, "end_line": 45, "snippet": "query = ..."},
            {"file": "src/db.py", "start_line": 10, "end_line": 12},
        ],
    }


def test_normalize_severity() -> None:
    assert normalize_severity("HIGH") == "High"
    assert normalize_severity("info") == "Info"
    assert normalize_severity("unknown") == "Info"


def test_numerical_severity() -> None:
    assert numerical_severity("high") == "S1"
    assert numerical_severity("Critical") == "S0"
    assert numerical_severity("info") == "S4"


def test_normalize_cwe() -> None:
    assert normalize_cwe("CWE-89") == 89
    assert normalize_cwe("89") == 89
    assert normalize_cwe(None) is None


def test_build_cvss_vector(sample_report: dict[str, Any]) -> None:
    vector = build_cvss_vector(sample_report["cvss_breakdown"])
    assert vector is not None
    assert vector.startswith("CVSS:3.1/")
    assert "AV:N" in vector


def test_build_cvss_vector_incomplete() -> None:
    assert build_cvss_vector({"attack_vector": "N"}) is None


def test_report_to_finding_verified_when_machine_verified(sample_report: dict[str, Any]) -> None:
    verified_report = {
        **sample_report,
        "verified": True,
        "verification_evidence": {
            "stdout": "exploit ok",
            "exit_code": 0,
            "status": "completed",
        },
    }
    finding = report_to_finding(verified_report, test_id=99)
    assert finding["verified"] is True
    assert "Machine-verified" in finding["steps_to_reproduce"]


def test_report_to_finding_required_fields(sample_report: dict[str, Any]) -> None:
    finding = report_to_finding(sample_report, test_id=99, found_by=[3])
    assert finding["test"] == 99
    assert finding["title"] == "SQL Injection"
    assert finding["severity"] == "High"
    assert finding["numerical_severity"] == "S1"
    assert finding["found_by"] == [3]
    assert "User input is not sanitized." in finding["description"]
    assert "Additional code locations" in finding["description"]
    assert finding["active"] is True
    assert finding["verified"] is False
    assert finding["unique_id_from_tool"] == "vuln-0001"
    assert finding["vuln_id_from_tool"] == "vuln-0001"
    assert finding["cvssv3_score"] == 8.1
    assert finding["cve"] == "CVE-2024-0001"
    assert finding["cwe"] == 89
    assert finding["mitigation"] == "Use parameterized queries."
    assert finding["file_path"] == "src/auth.py"
    assert finding["line"] == 42
    assert "Additional code locations" in finding["description"]


def test_report_to_finding_description_fallback() -> None:
    finding = report_to_finding(
        {"id": "vuln-0002", "title": "Missing header", "severity": "low"},
        test_id=1,
    )
    assert finding["description"] == "Missing header"


def test_report_to_finding_redact_poc(sample_report: dict[str, Any]) -> None:
    finding = report_to_finding(sample_report, test_id=1, redact_poc=True)
    assert "[redacted]" in finding["steps_to_reproduce"]
    assert "curl -X POST" not in finding["steps_to_reproduce"]


def test_truncate_for_defectdojo() -> None:
    assert truncate_for_defectdojo("short", 500) == "short"
    long_text = "x" * 600
    truncated = truncate_for_defectdojo(long_text, 500)
    assert truncated is not None
    assert len(truncated) == 500
    assert truncated.endswith("…")


def test_report_to_finding_truncates_varchar_fields() -> None:
    long_description = "d" * 700
    long_snippet = "s" * 800
    finding = report_to_finding(
        {
            "id": "vuln-0001",
            "title": "t" * 600,
            "severity": "high",
            "description": long_description,
            "impact": "i" * 700,
            "remediation_steps": "m" * 700,
            "code_locations": [{"file": "src/a.py", "start_line": 1, "snippet": long_snippet}],
        },
        test_id=1,
    )
    assert len(finding["title"]) <= 511
    assert len(finding["description"]) <= 500
    assert len(finding["impact"]) <= 500
    assert len(finding["mitigation"]) <= 500
    assert len(finding["sast_source_object"]) <= 500
    assert "## Full description" in finding["steps_to_reproduce"]
    assert long_description in finding["steps_to_reproduce"]


def test_batch_respects_varchar_limits(sample_report: dict[str, Any]) -> None:
    oversized = {
        **sample_report,
        "title": "t" * 600,
        "description": "d" * 5000,
        "impact": "i" * 5000,
        "remediation_steps": "m" * 5000,
        "code_locations": [{"file": "src/a.py", "start_line": 1, "snippet": "s" * 5000}],
    }
    batch = reports_to_batch_json([sample_report, oversized])
    assert len(batch["findings"]) == 2
    varchar_keys = {
        "title",
        "description",
        "impact",
        "mitigation",
        "unique_id_from_tool",
        "vuln_id_from_tool",
        "sast_source_object",
        "sast_sink_object",
        "component_name",
        "file_path",
        "cve",
    }
    for item in batch["findings"]:
        for key in varchar_keys:
            value = item.get(key)
            if isinstance(value, str):
                limit = (
                    511
                    if key == "title"
                    else 4000
                    if key == "file_path"
                    else 50
                    if key == "cve"
                    else 500
                )
                assert len(value) <= limit, (
                    f"{item.get('unique_id_from_tool')} {key} len={len(value)}"
                )


def test_reports_to_batch_json(sample_report: dict[str, Any]) -> None:
    batch = reports_to_batch_json([sample_report])
    assert len(batch["findings"]) == 1
    item = batch["findings"][0]
    assert "test" not in item
    assert "found_by" not in item
    assert item["unique_id_from_tool"] == "vuln-0001"


def test_report_to_generic_finding(sample_report: dict[str, Any]) -> None:
    item = report_to_generic_finding(sample_report)
    assert item["severity"] == "High"
    assert "test" not in item
    assert "found_by" not in item


def test_report_to_generic_finding_omits_found_by(sample_report: dict[str, Any]) -> None:
    api_finding = report_to_finding(sample_report, test_id=99, found_by=[3])
    generic = report_to_generic_finding(sample_report)
    assert "found_by" in api_finding
    assert "found_by" not in generic


def test_normalize_api_key_strips_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    from penthound.integrations.defectdojo.client import _api_key, _normalize_api_key

    assert _normalize_api_key("  Token abc123  ") == "abc123"
    assert _normalize_api_key("Bearer xyz") == "xyz"
    assert _normalize_api_key("plain-token") == "plain-token"

    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_API_KEY", "Token dd-secret")
    assert _api_key() == "dd-secret"


def test_api_key_rejects_spaces(monkeypatch: pytest.MonkeyPatch) -> None:
    from penthound.integrations.defectdojo.client import DefectDojoError, _api_key

    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_API_KEY", "part one part two")
    with pytest.raises(DefectDojoError, match="raw API token"):
        _api_key()


def test_is_defectdojo_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PENTHOUND_DEFECTDOJO_ENABLED", raising=False)
    assert is_defectdojo_enabled() is False
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENABLED", "1")
    assert is_defectdojo_enabled() is True


def test_is_defectdojo_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENABLED", "0")
    assert is_defectdojo_configured() is False

    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENABLED", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_URL", "https://dojo.example.com")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_API_KEY", "token")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_PRODUCT_ID", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENGAGEMENT_ID", "5")
    assert is_defectdojo_configured() is True


def test_defectdojo_push_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PENTHOUND_DEFECTDOJO_PUSH_MODE", raising=False)
    assert defectdojo_push_mode() == "both"
    assert should_push_realtime() is True
    assert should_push_batch() is True

    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_PUSH_MODE", "batch")
    assert should_push_realtime() is False
    assert should_push_batch() is True


@patch("penthound.integrations.defectdojo.client._request")
def test_push_finding_skipped_in_batch_mode(
    mock_request: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENABLED", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_URL", "https://dojo.example.com")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_API_KEY", "token")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_PRODUCT_ID", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENGAGEMENT_ID", "5")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_PUSH_MODE", "batch")

    from penthound.integrations.defectdojo.client import push_finding

    tracer = Tracer("run-batch-only")
    push_finding({"id": "vuln-1", "title": "T", "severity": "low", "description": "d"}, tracer)
    mock_request.assert_not_called()


def test_should_redact_poc(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PENTHOUND_DEFECTDOJO_REDACT_POC", raising=False)
    assert should_redact_poc() is False
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_REDACT_POC", "true")
    assert should_redact_poc() is True


@patch("penthound.integrations.defectdojo.client._validate_test_for_engagement", return_value=True)
def test_ensure_test_uses_configured_test_id(
    _mock_validate: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENABLED", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_URL", "https://dojo.example.com")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_API_KEY", "token")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_PRODUCT_ID", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENGAGEMENT_ID", "5")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_TEST_ID", "42")

    tracer = Tracer("run-1")
    from penthound.integrations.defectdojo.client import ensure_test

    test_id = ensure_test(tracer)
    assert test_id == 42
    assert tracer.run_metadata["defectdojo_test_id"] == 42


@patch("penthound.integrations.defectdojo.client._request")
def test_ensure_test_creates_test(
    mock_request: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENABLED", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_URL", "https://dojo.example.com")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_API_KEY", "token")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_PRODUCT_ID", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENGAGEMENT_ID", "5")
    monkeypatch.delenv("PENTHOUND_DEFECTDOJO_TEST_ID", raising=False)

    type_resp = MagicMock()
    type_resp.ok = True
    type_resp.json.return_value = {"results": [{"id": 3, "name": "Manual"}]}

    env_resp = MagicMock()
    env_resp.ok = True
    env_resp.json.return_value = {"results": [{"id": 2, "name": "Development"}]}

    list_resp = MagicMock()
    list_resp.ok = True
    list_resp.json.return_value = {"results": []}

    create_resp = MagicMock()
    create_resp.ok = True
    create_resp.json.return_value = {"id": 77}

    # ensure_test lists tests first, then resolves test_type + environment on create
    mock_request.side_effect = [list_resp, type_resp, env_resp, create_resp]

    tracer = Tracer("my-scan")
    tracer.set_scan_config({"targets": [{"url": "https://target.test"}]})

    from penthound.integrations.defectdojo.client import ensure_test

    test_id = ensure_test(tracer)
    assert test_id == 77
    assert mock_request.call_count == 4
    create_call = mock_request.call_args_list[-1]
    assert create_call.kwargs["json_body"]["test_type"] == 3
    assert create_call.kwargs["json_body"]["environment"] == 2


@patch("penthound.integrations.defectdojo.client._resolve_test_type_id", return_value=3)
@patch("penthound.integrations.defectdojo.client._request")
def test_push_finding(
    mock_request: MagicMock,
    _mock_test_type: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENABLED", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_URL", "https://dojo.example.com")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_API_KEY", "token")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_PRODUCT_ID", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENGAGEMENT_ID", "5")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_TEST_ID", "10")

    resp = MagicMock()
    resp.ok = True
    resp.json.return_value = {"id": 1001}
    mock_request.return_value = resp

    tracer = Tracer("run-push")
    tracer.run_metadata["defectdojo_test_id"] = 10

    from penthound.integrations.defectdojo.client import push_finding

    report = {
        "id": "vuln-0001",
        "title": "XSS",
        "severity": "medium",
        "description": "Reflected XSS",
    }
    push_finding(report, tracer)

    mock_request.assert_called_once()
    args, kwargs = mock_request.call_args
    assert args[0] == "POST"
    assert args[1] == "/api/v2/findings/"
    assert kwargs["json_body"]["test"] == 10
    assert kwargs["json_body"]["found_by"] == [3]
    assert kwargs["json_body"]["numerical_severity"] == "S2"


@patch("penthound.integrations.defectdojo.client._resolve_test_type_id", return_value=3)
@patch("penthound.integrations.defectdojo.client._request")
def test_push_scan_batch(
    mock_request: MagicMock,
    _mock_test_type: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENABLED", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_URL", "https://dojo.example.com")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_API_KEY", "token")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_PRODUCT_ID", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENGAGEMENT_ID", "5")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_TEST_ID", "10")

    resp = MagicMock()
    resp.ok = True
    captured: dict[str, Any] = {}

    def _capture(*args: Any, **kwargs: Any) -> MagicMock:
        file_tuple = kwargs["files"]["file"]
        # The file part is now immutable bytes (retry-safe), not a stream — read directly.
        captured["payload"] = json.loads(file_tuple[1])
        captured["data"] = kwargs["data"]
        return resp

    mock_request.side_effect = _capture

    tracer = Tracer("run-batch")
    tracer.run_metadata["defectdojo_test_id"] = 10

    from penthound.integrations.defectdojo.client import push_scan_batch

    reports = [
        {"id": "vuln-0001", "title": "A", "severity": "low", "description": "d1"},
        {"id": "vuln-0002", "title": "B", "severity": "high", "description": "d2"},
    ]
    push_scan_batch(reports, tracer)

    mock_request.assert_called_once()
    assert mock_request.call_args[0][1] == "/api/v2/import-scan/"
    assert captured["data"]["scan_type"] == "Generic Findings Import"
    assert captured["data"]["active"] == "true"
    assert captured["data"]["test"] == "10"
    assert captured["data"]["product"] == "1"
    assert len(captured["payload"]["findings"]) == 2
    assert "found_by" not in captured["payload"]["findings"][0]
    assert captured["payload"]["findings"][0]["numerical_severity"] == "S3"


@patch("penthound.integrations.defectdojo.push_finding")
def test_tracer_add_vulnerability_report_calls_push_finding(
    mock_push: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tracer = Tracer("tracer-dd")
    tracer.add_vulnerability_report(
        title="Open redirect",
        severity="medium",
        description="Redirect param not validated.",
    )

    mock_push.assert_called_once()
    report_arg = mock_push.call_args[0][0]
    assert report_arg["id"] == "vuln-0001"


@patch("penthound.integrations.defectdojo.try_push_scan_batch")
def test_tracer_save_run_data_calls_push_scan_batch(
    mock_batch: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENABLED", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_URL", "https://dojo.example.com")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_API_KEY", "token")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_PRODUCT_ID", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENGAGEMENT_ID", "5")
    tracer = Tracer("tracer-batch")
    tracer.add_vulnerability_report(
        title="IDOR",
        severity="high",
        description="Access other user data.",
    )
    tracer.update_scan_final_fields(
        executive_summary="Summary",
        methodology="Method",
        technical_analysis="Analysis",
        recommendations="Fix IDOR",
    )

    mock_batch.assert_called_once()
    tracer_arg = mock_batch.call_args[0][0]
    assert tracer_arg is tracer
    assert len(tracer.vulnerability_reports) == 1


@patch("penthound.integrations.defectdojo.client._request")
def test_validate_connection_ok(mock_request: MagicMock, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENABLED", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_URL", "https://dojo.example.com")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_API_KEY", "token")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_PRODUCT_ID", "1")
    monkeypatch.setenv("PENTHOUND_DEFECTDOJO_ENGAGEMENT_ID", "5")

    engagement_resp = MagicMock()
    engagement_resp.ok = True
    engagement_resp.json.return_value = {"id": 5}

    product_resp = MagicMock()
    product_resp.ok = True
    product_resp.json.return_value = {"id": 1}

    type_resp = MagicMock()
    type_resp.ok = True
    type_resp.json.return_value = {"results": [{"id": 3, "name": "Manual"}]}

    env_resp = MagicMock()
    env_resp.ok = True
    env_resp.json.return_value = {"results": [{"id": 2, "name": "Development"}]}

    mock_request.side_effect = [engagement_resp, product_resp, type_resp, env_resp]

    from penthound.integrations.defectdojo.client import validate_connection

    result = validate_connection()
    assert result["ok"] is True
    assert "engagement 5 reachable" in result["checks"]
