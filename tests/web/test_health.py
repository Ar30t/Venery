"""Health and readiness endpoints."""

from __future__ import annotations

from unittest.mock import patch

from fastapi.testclient import TestClient

from penthound.web.app import create_app


def test_health_ok() -> None:
    client = TestClient(create_app())
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_readiness_requires_llm(monkeypatch) -> None:
    monkeypatch.delenv("PENTHOUND_LLM", raising=False)
    client = TestClient(create_app())
    response = client.get("/api/health/ready")
    assert response.status_code == 503


def test_readiness_kubernetes_backend(monkeypatch) -> None:
    monkeypatch.setenv("PENTHOUND_LLM", "openai/gpt-4o")
    monkeypatch.setenv("PENTHOUND_RUNTIME_BACKEND", "kubernetes")
    with patch(
        "penthound.runtime.kubernetes_runtime.KubernetesRuntime.verify_available",
        return_value=None,
    ):
        client = TestClient(create_app())
        response = client.get("/api/health/ready")
    assert response.status_code == 200
    assert response.json()["runtime_backend"] == "kubernetes"
