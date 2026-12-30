"""DefectDojo HTTP client for findings and batch import."""

from __future__ import annotations

import json
import logging
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import requests
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential

from penthound.config import Config
from penthound.integrations.defectdojo.flags import (
    is_defectdojo_configured,
    is_defectdojo_enabled,
    should_push_batch,
    should_push_realtime,
    should_redact_poc,
)
from penthound.integrations.defectdojo.mapper import (
    report_to_finding,
    reports_to_batch_json,
)


if TYPE_CHECKING:
    from penthound.telemetry.tracer import Tracer

logger = logging.getLogger(__name__)

_REQUEST_TIMEOUT = 30
_SCAN_TYPE = "Generic Findings Import"

_cached_test_type_id: int | None = None
_cached_environment_id: int | None = None
_http_session: requests.Session | None = None
_PAGE_SIZE = 100


class DefectDojoError(Exception):
    """DefectDojo API error."""


def _base_url() -> str:
    url = (Config.get("penthound_defectdojo_url") or "").strip().rstrip("/")
    if not url:
        msg = "PENTHOUND_DEFECTDOJO_URL is not set"
        raise DefectDojoError(msg)
    return url


def _normalize_api_key(raw: str) -> str:
    """Return the bare DefectDojo API token (no Authorization prefix)."""
    key = raw.strip()
    if len(key) >= 6 and key[:6].lower() == "token ":
        key = key[6:].strip()
    elif len(key) >= 7 and key[:7].lower() == "bearer ":
        key = key[7:].strip()
    return key


def _api_key() -> str:
    key = _normalize_api_key(Config.get("penthound_defectdojo_api_key") or "")
    if not key:
        msg = "PENTHOUND_DEFECTDOJO_API_KEY is not set"
        raise DefectDojoError(msg)
    if " " in key:
        msg = (
            "PENTHOUND_DEFECTDOJO_API_KEY must be the raw API token only "
            "(no spaces; do not include a 'Token' prefix — Penthound adds that)"
        )
        raise DefectDojoError(msg)
    return key


def _product_id() -> int | None:
    raw = (Config.get("penthound_defectdojo_product_id") or "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError as exc:
        msg = f"Invalid PENTHOUND_DEFECTDOJO_PRODUCT_ID: {raw}"
        raise DefectDojoError(msg) from exc


def _engagement_id() -> int:
    raw = (Config.get("penthound_defectdojo_engagement_id") or "").strip()
    if not raw:
        msg = "PENTHOUND_DEFECTDOJO_ENGAGEMENT_ID is not set"
        raise DefectDojoError(msg)
    try:
        return int(raw)
    except ValueError as exc:
        msg = f"Invalid PENTHOUND_DEFECTDOJO_ENGAGEMENT_ID: {raw}"
        raise DefectDojoError(msg) from exc


def _configured_test_id() -> int | None:
    raw = (Config.get("penthound_defectdojo_test_id") or "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        logger.warning("Invalid PENTHOUND_DEFECTDOJO_TEST_ID: %s", raw)
        return None


def _session() -> requests.Session:
    global _http_session  # noqa: PLW0603
    if _http_session is None:
        _http_session = requests.Session()
        _http_session.headers.update(
            {
                "Authorization": f"Token {_api_key()}",
                "Accept": "application/json",
            },
        )
    return _http_session


def _is_retryable_request_error(exc: BaseException) -> bool:
    if isinstance(exc, (requests.ConnectionError, requests.Timeout)):
        return True
    if isinstance(exc, requests.HTTPError) and exc.response is not None:
        return exc.response.status_code in (429, 500, 502, 503, 504)
    return False


def record_defectdojo_error(tracer: Tracer, message: str) -> None:
    errors = tracer.run_metadata.setdefault("defectdojo_errors", [])
    if isinstance(errors, list):
        errors.append(message[:500])


def _log_api_failure(method: str, path: str, response: requests.Response) -> None:
    detail = ""
    try:
        payload = response.json()
        if isinstance(payload, dict):
            detail = str(payload.get("detail") or payload)[:400]
        else:
            detail = str(payload)[:400]
    except Exception:  # noqa: BLE001
        detail = (response.text or "")[:400]
    logger.warning(
        "DefectDojo API %s %s failed: HTTP %s — %s",
        method,
        path,
        response.status_code,
        detail or "(no body)",
    )


@retry(
    retry=retry_if_exception(_is_retryable_request_error),
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=1, min=1, max=8),
    reraise=True,
)
def _request(
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
    files: dict[str, Any] | None = None,
    data: dict[str, Any] | None = None,
) -> requests.Response:
    url = f"{_base_url()}{path}"
    response = _session().request(
        method,
        url,
        json=json_body,
        params=params,
        files=files,
        data=data,
        timeout=_REQUEST_TIMEOUT,
    )
    if not response.ok:
        _log_api_failure(method, path, response)
        response.raise_for_status()
    return response


def _paginated_results(response: requests.Response) -> list[dict[str, Any]]:
    payload = response.json()
    if isinstance(payload, list):
        return payload
    return list(payload.get("results", []))


def _fetch_all_pages(
    path: str,
    *,
    params: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Fetch all pages from a DefectDojo list endpoint (limit/offset)."""
    base_params = dict(params or {})
    base_params.setdefault("limit", _PAGE_SIZE)
    collected: list[dict[str, Any]] = []
    offset = 0

    while True:
        page_params = {**base_params, "offset": offset}
        response = _request("GET", path, params=page_params)
        page = _paginated_results(response)
        collected.extend(page)
        payload = response.json()
        if not isinstance(payload, dict) or not payload.get("next") or len(page) < _PAGE_SIZE:
            break
        offset += len(page)

    return collected


def _resolve_test_type_id() -> int:
    """DefectDojo expects test_type as a numeric FK, not a name string."""
    global _cached_test_type_id  # noqa: PLW0603
    if _cached_test_type_id is not None:
        return _cached_test_type_id

    types = _fetch_all_pages("/api/v2/test_types/")
    if not types:
        msg = "No test types in DefectDojo — add one in the UI first"
        raise DefectDojoError(msg)

    preferred = ("Manual", "Pen Test", "Static Check", "None")
    for name in preferred:
        for item in types:
            if str(item.get("name", "")).lower() == name.lower():
                _cached_test_type_id = int(item["id"])
                logger.info("DefectDojo: using test_type %s (id %s)", name, _cached_test_type_id)
                return _cached_test_type_id

    _cached_test_type_id = int(types[0]["id"])
    logger.info(
        "DefectDojo: using test_type %s (id %s)",
        types[0].get("name"),
        _cached_test_type_id,
    )
    return _cached_test_type_id


def _resolve_environment_id() -> int:
    """Environment is required for test creation on many DefectDojo versions."""
    global _cached_environment_id  # noqa: PLW0603
    if _cached_environment_id is not None:
        return _cached_environment_id

    envs = _fetch_all_pages("/api/v2/development_environments/")
    if not envs:
        msg = "No environments in DefectDojo — create one under Engagements first"
        raise DefectDojoError(msg)

    preferred = ("Development", "Default", "Production", "Staging")
    for name in preferred:
        for item in envs:
            if str(item.get("name", "")).lower() == name.lower():
                _cached_environment_id = int(item["id"])
                logger.info(
                    "DefectDojo: using environment %s (id %s)",
                    name,
                    _cached_environment_id,
                )
                return _cached_environment_id

    _cached_environment_id = int(envs[0]["id"])
    logger.info(
        "DefectDojo: using environment %s (id %s)",
        envs[0].get("name"),
        _cached_environment_id,
    )
    return _cached_environment_id


def validate_connection() -> dict[str, Any]:
    """Probe DefectDojo config and API connectivity (for Settings / ops)."""
    result: dict[str, Any] = {
        "ok": False,
        "enabled": is_defectdojo_enabled(),
        "configured": is_defectdojo_configured(),
        "checks": [],
        "errors": [],
    }

    if not is_defectdojo_configured():
        missing = []
        if (Config.get("penthound_defectdojo_enabled") or "").strip() not in (
            "1",
            "true",
            "yes",
            "on",
        ):
            missing.append("PENTHOUND_DEFECTDOJO_ENABLED")
        if not (Config.get("penthound_defectdojo_url") or "").strip():
            missing.append("PENTHOUND_DEFECTDOJO_URL")
        if not (Config.get("penthound_defectdojo_api_key") or "").strip():
            missing.append("PENTHOUND_DEFECTDOJO_API_KEY")
        if not (Config.get("penthound_defectdojo_product_id") or "").strip():
            missing.append("PENTHOUND_DEFECTDOJO_PRODUCT_ID")
        if not (Config.get("penthound_defectdojo_engagement_id") or "").strip():
            missing.append("PENTHOUND_DEFECTDOJO_ENGAGEMENT_ID")
        result["errors"].append(f"Not fully configured. Missing: {', '.join(missing)}")
        return result

    try:
        engagement_id = _engagement_id()
        _request("GET", f"/api/v2/engagements/{engagement_id}/")
        result["checks"].append(f"engagement {engagement_id} reachable")

        product_id = _product_id()
        if product_id is not None:
            _request("GET", f"/api/v2/products/{product_id}/")
            result["checks"].append(f"product {product_id} reachable")

        test_type_id = _resolve_test_type_id()
        result["checks"].append(f"test_type id {test_type_id} resolved")

        environment_id = _resolve_environment_id()
        result["checks"].append(f"environment id {environment_id} resolved")

        configured_test = _configured_test_id()
        if configured_test is not None:
            _request("GET", f"/api/v2/tests/{configured_test}/")
            result["checks"].append(f"configured test {configured_test} exists")

        result["ok"] = True
    except DefectDojoError as exc:
        result["errors"].append(str(exc))
    except requests.HTTPError:
        result["errors"].append("HTTP error — check URL, API token, and network access")
    except requests.RequestException as exc:
        result["errors"].append(f"Connection failed: {exc}")

    return result


def get_test_id(tracer: Tracer) -> int | None:
    cached = tracer.run_metadata.get("defectdojo_test_id")
    if cached is not None:
        return int(cached)
    return None


def _set_test_id(tracer: Tracer, test_id: int) -> None:
    tracer.run_metadata["defectdojo_test_id"] = test_id


def _test_title(tracer: Tracer) -> str:
    run_name = tracer.run_name or tracer.run_id
    return f"Penthound - {run_name}"


def _validate_test_for_engagement(test_id: int, engagement_id: int) -> bool:
    try:
        response = _request("GET", f"/api/v2/tests/{test_id}/")
        payload = response.json()
        return int(payload.get("engagement", -1)) == engagement_id
    except Exception:  # noqa: BLE001
        return False


def _targets_from_scan_config(tracer: Tracer) -> tuple[str | None, str | None]:
    if not tracer.scan_config:
        return None, None
    targets = tracer.scan_config.get("targets") or []
    if not targets:
        return None, None
    first = targets[0]
    if isinstance(first, dict):
        url = first.get("url") or first.get("target") or first.get("name")
        return (str(url) if url else None, str(url) if url else None)
    if isinstance(first, str):
        return first, first
    return None, None


def ensure_test(tracer: Tracer) -> int | None:
    """Ensure a DefectDojo test exists for this run; return test id or None."""
    if not is_defectdojo_configured():
        return None

    existing = get_test_id(tracer)
    if existing is not None:
        return existing

    fixed = _configured_test_id()
    engagement_id = _engagement_id()
    if fixed is not None:
        if _validate_test_for_engagement(fixed, engagement_id):
            _set_test_id(tracer, fixed)
            logger.info("DefectDojo: using configured test %s", fixed)
            return fixed
        logger.warning(
            "DefectDojo: configured test %s invalid for engagement %s; creating new test",
            fixed,
            engagement_id,
        )

    title = _test_title(tracer)

    try:
        for test in _fetch_all_pages(
            "/api/v2/tests/",
            params={"engagement": engagement_id},
        ):
            if test.get("title") == title:
                test_id = int(test["id"])
                _set_test_id(tracer, test_id)
                logger.info("DefectDojo: reusing test %s (%s)", test_id, title)
                return test_id

        target_start, target_end = _targets_from_scan_config(tracer)
        today = datetime.now(UTC).strftime("%Y-%m-%d")
        payload: dict[str, Any] = {
            "engagement": engagement_id,
            "title": title,
            "test_type": _resolve_test_type_id(),
            "environment": _resolve_environment_id(),
            "target_start": target_start or today,
            "target_end": target_end or today,
        }
        create_resp = _request("POST", "/api/v2/tests/", json_body=payload)
        test_id = int(create_resp.json()["id"])
        _set_test_id(tracer, test_id)
        logger.info("DefectDojo: created test %s (%s)", test_id, title)
        return test_id
    except Exception:  # noqa: BLE001
        logger.warning("DefectDojo: failed to ensure test", exc_info=True)
        return None


def _post_finding_body(body: dict[str, Any]) -> dict[str, Any]:
    response = _request("POST", "/api/v2/findings/", json_body=body)
    return response.json()


def push_finding(report: dict[str, Any], tracer: Tracer) -> None:
    """Push a single finding to DefectDojo via POST /api/v2/findings/."""
    if not is_defectdojo_configured() or not should_push_realtime():
        return

    test_id = get_test_id(tracer)
    if test_id is None:
        test_id = ensure_test(tracer)
    if test_id is None:
        logger.warning("DefectDojo: skipping finding %s (no test id)", report.get("id"))
        return

    body = report_to_finding(
        report,
        test_id=test_id,
        redact_poc=should_redact_poc(),
        found_by=[_resolve_test_type_id()],
    )

    try:
        result = _post_finding_body(body)
    except requests.HTTPError:
        # Retry with minimal payload if optional fields caused validation errors
        minimal = {
            "test": test_id,
            "title": body["title"],
            "description": body["description"],
            "severity": body["severity"],
            "numerical_severity": body["numerical_severity"],
            "found_by": body["found_by"],
            "date": body.get("date"),
            "active": True,
            "verified": bool(body.get("verified", False)),
        }
        if body.get("unique_id_from_tool"):
            minimal["unique_id_from_tool"] = body["unique_id_from_tool"]
        try:
            result = _post_finding_body(minimal)
            logger.info(
                "DefectDojo: pushed finding %s with minimal payload",
                report.get("id"),
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "DefectDojo: failed to push finding %s after retry",
                report.get("id"),
                exc_info=True,
            )
            record_defectdojo_error(tracer, f"push finding {report.get('id')}: {exc}")
            return
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "DefectDojo: failed to push finding %s",
            report.get("id"),
            exc_info=True,
        )
        record_defectdojo_error(tracer, f"push finding {report.get('id')}: {exc}")
        return

    logger.info(
        "DefectDojo: pushed finding %s to test %s (finding id %s)",
        report.get("id"),
        test_id,
        result.get("id"),
    )


def _import_scan_multipart(
    reports: list[dict[str, Any]],
    *,
    test_id: int,
    engagement_id: int,
) -> None:
    batch = reports_to_batch_json(reports, redact_poc=should_redact_poc())
    scan_date = datetime.now(UTC).strftime("%Y-%m-%d")
    close_old = Config.get("penthound_defectdojo_close_old_findings") or "false"
    minimum_severity = (Config.get("penthound_defectdojo_minimum_severity") or "").strip()

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".json",
            prefix="penthound_findings_",
            delete=False,
            encoding="utf-8",
        ) as tmp:
            json.dump(batch, tmp, indent=2)
            tmp_path = Path(tmp.name)

        data: dict[str, str] = {
            "scan_type": _SCAN_TYPE,
            "engagement": str(engagement_id),
            "test": str(test_id),
            "scan_date": scan_date,
            "active": "true",
            "verified": "false",
            "close_old_findings": "true"
            if close_old.strip().lower() in ("1", "true", "yes", "on")
            else "false",
        }
        product_id = _product_id()
        if product_id is not None:
            data["product"] = str(product_id)
        if minimum_severity:
            data["minimum_severity"] = minimum_severity

        # Pass immutable bytes, never a stream: _request is tenacity-retried and a stream
        # would be read to EOF on the first attempt, so a retry would upload an empty body
        # (DefectDojo 400 "Expecting value: line 1 column 1 (char 0)"). requests re-encodes
        # bytes from scratch on every attempt.
        file_bytes = tmp_path.read_bytes()
        files = {
            "file": ("penthound_findings.json", file_bytes, "application/json"),
        }
        # import-scan works for API-created tests; reimport often fails without prior import
        _request(
            "POST",
            "/api/v2/import-scan/",
            files=files,
            data=data,
        )

        logger.info(
            "DefectDojo: imported %d finding(s) to test %s",
            len(reports),
            test_id,
        )
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def push_scan_batch(reports: list[dict[str, Any]], tracer: Tracer) -> None:
    """Batch import findings for reconciliation via Generic Findings Import."""
    if not is_defectdojo_configured() or not should_push_batch():
        return
    if not reports:
        return

    test_id = get_test_id(tracer)
    if test_id is None:
        test_id = ensure_test(tracer)
    if test_id is None:
        logger.warning("DefectDojo: skipping batch import (no test id)")
        record_defectdojo_error(tracer, "batch import skipped: no test id")
        return

    engagement_id = _engagement_id()

    try:
        _import_scan_multipart(reports, test_id=test_id, engagement_id=engagement_id)
        tracer.run_metadata["defectdojo_batch_pushed"] = True
    except Exception as exc:  # noqa: BLE001
        logger.warning("DefectDojo: batch import failed", exc_info=True)
        record_defectdojo_error(tracer, f"batch import: {exc}")


def try_push_scan_batch(tracer: Tracer) -> None:
    """Push batch import once per run when batch mode is enabled."""
    if tracer.run_metadata.get("defectdojo_batch_pushed"):
        return
    if not tracer.vulnerability_reports:
        return
    push_scan_batch(tracer.vulnerability_reports, tracer)


def reset_client_cache() -> None:
    """Clear resolved FK caches (useful in tests)."""
    global _cached_test_type_id, _cached_environment_id, _http_session  # noqa: PLW0603
    _cached_test_type_id = None
    _cached_environment_id = None
    if _http_session is not None:
        _http_session.close()
        _http_session = None
