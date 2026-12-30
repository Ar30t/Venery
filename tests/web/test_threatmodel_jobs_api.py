"""API tests for the Lymer async job endpoints (LLM + persistence mocked)."""

import asyncio
import time

import pytest
from fastapi.testclient import TestClient

from lymer import ThreatModelError
from lymer.jobs import job_manager
from lymer.schemas import Threat, ThreatModelResult
from penthound.web.app import create_app
from venery.store import store


@pytest.fixture(autouse=True)
def _reset_jobs():
    # The job manager is a process-wide singleton; isolate tests from each other.
    job_manager._jobs.clear()
    job_manager._tasks.clear()
    yield
    job_manager._jobs.clear()
    job_manager._tasks.clear()


async def _noop_persist(result, kind, identifier, source_text="") -> None:
    # Same signature as the real _persist (incl. the source_text kwarg the runners now
    # pass) so the runner call is exercised.
    return None


def _fake_extract(data) -> str:
    return "extracted prd"


def _poll(client: TestClient, job_id: str, timeout: float = 5.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        resp = client.get(f"/api/threatmodel/jobs/{job_id}")
        assert resp.status_code == 200
        data = resp.json()
        if data["status"] in ("done", "error"):
            return data
        time.sleep(0.02)
    raise AssertionError("job did not finish in time")


def test_create_job_returns_202_then_completes(monkeypatch) -> None:
    async def fake_model_threats(text, name=None, source_kind="description") -> ThreatModelResult:
        return ThreatModelResult(name=name or "Sys", summary="s")

    monkeypatch.setattr("lymer.api.model_threats", fake_model_threats)
    monkeypatch.setattr("lymer.api._persist", _noop_persist)

    with TestClient(create_app()) as client:
        resp = client.post(
            "/api/threatmodel/jobs", json={"mode": "text", "description": "a system"}
        )
        assert resp.status_code == 202
        body = resp.json()
        assert body["status"] == "queued"
        data = _poll(client, body["job_id"])
    assert data["status"] == "done"
    assert data["result"]["name"] == "Sys"


def test_job_runs_across_a_real_await(monkeypatch) -> None:
    # Regression: the job must run on the persistent loop the `with` client keeps,
    # not pass only because the mock returns without ever suspending.
    async def slow_model(text, name=None, source_kind="description") -> ThreatModelResult:
        await asyncio.sleep(0.05)
        return ThreatModelResult(name="Slow", summary="s")

    monkeypatch.setattr("lymer.api.model_threats", slow_model)
    monkeypatch.setattr("lymer.api._persist", _noop_persist)

    with TestClient(create_app()) as client:
        resp = client.post("/api/threatmodel/jobs", json={"mode": "text", "description": "x"})
        data = _poll(client, resp.json()["job_id"])
    assert data["status"] == "done"
    assert data["result"]["name"] == "Slow"


def test_job_surfaces_model_error(monkeypatch) -> None:
    async def boom(text, name=None, source_kind="description") -> ThreatModelResult:
        raise ThreatModelError("model failed")

    monkeypatch.setattr("lymer.api.model_threats", boom)
    monkeypatch.setattr("lymer.api._persist", _noop_persist)

    with TestClient(create_app()) as client:
        resp = client.post("/api/threatmodel/jobs", json={"mode": "text", "description": "x"})
        assert resp.status_code == 202
        data = _poll(client, resp.json()["job_id"])
    assert data["status"] == "error"
    assert "model failed" in data["error"]
    assert "result" not in data


def test_create_job_validates_input() -> None:
    with TestClient(create_app()) as client:
        blank = client.post("/api/threatmodel/jobs", json={"mode": "text", "description": "   "})
        assert blank.status_code == 400
        no_url = client.post("/api/threatmodel/jobs", json={"mode": "github_repo"})
        assert no_url.status_code == 400


def test_get_unknown_job_is_404() -> None:
    with TestClient(create_app()) as client:
        assert client.get("/api/threatmodel/jobs/does-not-exist").status_code == 404


def test_list_jobs_reflects_submitted(monkeypatch) -> None:
    async def fake(text, name=None, source_kind="description") -> ThreatModelResult:
        return ThreatModelResult(name="L", summary="s")

    monkeypatch.setattr("lymer.api.model_threats", fake)
    monkeypatch.setattr("lymer.api._persist", _noop_persist)

    with TestClient(create_app()) as client:
        client.post("/api/threatmodel/jobs", json={"mode": "text", "description": "x"})
        resp = client.get("/api/threatmodel/jobs")
        assert resp.status_code == 200
        jobs = resp.json()
    assert isinstance(jobs, list)
    assert len(jobs) == 1  # singleton reset by the fixture, so exactly one


def test_job_label_redacts_secret_in_url(monkeypatch) -> None:
    async def fake(text, name=None, source_kind="description") -> ThreatModelResult:
        return ThreatModelResult(name="R", summary="s")

    async def fake_resolve(body) -> tuple[str, str]:  # avoid a real GitHub fetch
        return "digest", "code"

    monkeypatch.setattr("lymer.api.model_threats", fake)
    monkeypatch.setattr("lymer.api._resolve_source", fake_resolve)
    monkeypatch.setattr("lymer.api._persist", _noop_persist)

    repo_url = "https://github.com/o/r?token=ghp_abcdefghijklmnopqrstuvwxyz0123456789"
    with TestClient(create_app()) as client:
        resp = client.post("/api/threatmodel/jobs", json={"mode": "github_repo", "url": repo_url})
        detail = client.get(f"/api/threatmodel/jobs/{resp.json()['job_id']}").json()
    assert "ghp_abcdefghijklmnopqrstuvwxyz0123456789" not in detail["label"]


def test_upload_job_completes(monkeypatch) -> None:
    monkeypatch.setattr("lymer.api.extract_pdf_text", _fake_extract)

    async def fake_model(text, name=None, source_kind="description") -> ThreatModelResult:
        return ThreatModelResult(name=name or "PRD", summary="s")

    monkeypatch.setattr("lymer.api.model_threats", fake_model)
    monkeypatch.setattr("lymer.api._persist", _noop_persist)

    with TestClient(create_app()) as client:
        resp = client.post(
            "/api/threatmodel/jobs/upload",
            files={"file": ("prd.pdf", b"%PDF-fake-bytes", "application/pdf")},
            data={"name": "MyPRD"},
        )
        assert resp.status_code == 202
        data = _poll(client, resp.json()["job_id"])
    assert data["status"] == "done"
    assert data["result"]["name"] == "MyPRD"


def test_upload_rejects_empty_file() -> None:
    with TestClient(create_app()) as client:
        resp = client.post(
            "/api/threatmodel/jobs/upload",
            files={"file": ("empty.pdf", b"", "application/pdf")},
        )
    assert resp.status_code == 400


def test_upload_rejects_oversized_file(monkeypatch) -> None:
    monkeypatch.setattr("lymer.api.MAX_PDF_BYTES", 10)
    with TestClient(create_app()) as client:
        resp = client.post(
            "/api/threatmodel/jobs/upload",
            files={"file": ("big.pdf", b"x" * 50, "application/pdf")},
        )
    assert resp.status_code == 400


def test_export_endpoint_sarif_csv_and_errors(monkeypatch) -> None:
    model = ThreatModelResult(
        name="Billing API",
        summary="s",
        threats=[
            Threat(
                stable_id="a",
                title="SQLi",
                component="API",
                stride="Tampering",
                description="d",
                severity="high",
                cwe=["CWE-89"],
            )
        ],
    ).model_dump()
    monkeypatch.setattr(store, "get_threat_model", lambda *_a, **_k: {"model": model})

    with TestClient(create_app()) as client:
        sarif = client.get("/api/threatmodel/asset/abc/export?format=sarif")
        assert sarif.status_code == 200
        assert sarif.json()["version"] == "2.1.0"
        assert "attachment" in sarif.headers["content-disposition"]

        csv_resp = client.get("/api/threatmodel/asset/abc/export?format=csv")
        assert csv_resp.status_code == 200
        assert csv_resp.text.startswith("severity,stride,component,title")

        assert client.get("/api/threatmodel/asset/abc/export?format=xml").status_code == 400


def test_export_endpoint_404_without_model(monkeypatch) -> None:
    monkeypatch.setattr(store, "get_threat_model", lambda *_a, **_k: None)
    with TestClient(create_app()) as client:
        assert client.get("/api/threatmodel/asset/none/export").status_code == 404


def test_list_jobs_omits_result_payload(monkeypatch) -> None:
    # The list stays light: a finished job carries no result here, but the
    # single-job GET still does. (Up to 500 jobs are retained.)
    async def fake(text, name=None, source_kind="description") -> ThreatModelResult:
        return ThreatModelResult(name="Listed", summary="s")

    monkeypatch.setattr("lymer.api.model_threats", fake)
    monkeypatch.setattr("lymer.api._persist", _noop_persist)

    with TestClient(create_app()) as client:
        job_id = client.post(
            "/api/threatmodel/jobs", json={"mode": "text", "description": "x"}
        ).json()["job_id"]
        _poll(client, job_id)  # drive it to done

        listed = client.get("/api/threatmodel/jobs").json()
        assert len(listed) == 1
        assert listed[0]["status"] == "done"
        assert "result" not in listed[0]  # omitted in the list
        # asset_id is always present; None here because _persist was a no-op — this
        # is the signal the UI uses to surface a done-but-unpersisted job.
        assert listed[0]["asset_id"] is None

        detail = client.get(f"/api/threatmodel/jobs/{job_id}").json()
        assert detail["result"]["name"] == "Listed"  # present in the single GET


def test_list_persisted_models_endpoint(monkeypatch) -> None:
    saved = [
        {
            "asset_id": "a1",
            "kind": "system",
            "identifier": "billing",
            "name": "Billing",
            "created_at": "2026-07-17T00:00:00+00:00",
            "last_modeled_at": "2026-07-17T01:00:00+00:00",
            "versions": 2,
            "latest_version": 2,
            "threats": 5,
        }
    ]
    monkeypatch.setattr(store, "list_threat_model_assets", lambda: saved)
    with TestClient(create_app()) as client:
        resp = client.get("/api/threatmodel/models")
        assert resp.status_code == 200
        body = resp.json()
    assert len(body) == 1
    assert body[0]["asset_id"] == "a1"
    assert body[0]["threats"] == 5


def test_list_persisted_models_redacts_secret_identifier(monkeypatch) -> None:
    # The identifier is the raw source URL and can carry a token; it must be
    # scrubbed before it reaches the browser (it is also the fallback panel title).
    fake_pat = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
    saved = [
        {
            "asset_id": "a1",
            "kind": "repo",
            "identifier": f"https://github.com/o/r?token={fake_pat}",
            "name": "",
            "created_at": "2026-07-17T00:00:00+00:00",
            "last_modeled_at": "2026-07-17T01:00:00+00:00",
            "versions": 1,
            "latest_version": 1,
            "threats": 0,
        }
    ]
    monkeypatch.setattr(store, "list_threat_model_assets", lambda: saved)
    with TestClient(create_app()) as client:
        resp = client.get("/api/threatmodel/models")
    assert fake_pat not in resp.text  # not anywhere in the serialized body
    assert fake_pat not in resp.json()[0]["identifier"]


def test_get_persisted_model_injects_asset_id(monkeypatch) -> None:
    # The stored snapshot is serialized before asset_id is assigned, so it is null
    # on disk; the reopen endpoint must inject the asset_id it was fetched under.
    model = ThreatModelResult(name="Billing", summary="s").model_dump()
    assert model["asset_id"] is None
    monkeypatch.setattr(store, "get_threat_model", lambda *_a, **_k: {"model": model})
    with TestClient(create_app()) as client:
        resp = client.get("/api/threatmodel/asset/a1")
        assert resp.status_code == 200
        body = resp.json()
    assert body["asset_id"] == "a1"
    assert body["name"] == "Billing"


def test_get_persisted_model_404_when_absent(monkeypatch) -> None:
    monkeypatch.setattr(store, "get_threat_model", lambda *_a, **_k: None)
    with TestClient(create_app()) as client:
        assert client.get("/api/threatmodel/asset/nope").status_code == 404
