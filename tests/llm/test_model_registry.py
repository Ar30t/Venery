"""Custom model registry: persistence, OpenRouter mapping, and the /api/models API."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import litellm
import pytest
from fastapi.testclient import TestClient
from litellm import supports_reasoning

from penthound.config import Config
from penthound.llm import model_registry as mr
from penthound.web.app import create_app


if TYPE_CHECKING:
    from pathlib import Path

# A fake OpenRouter catalog entry so tests never hit the network.
FAKE_CATALOG = [
    {
        "id": "z-ai/glm-test",
        "context_length": 200000,
        "architecture": {"input_modalities": ["text"]},
        "top_provider": {"max_completion_tokens": 8192},
        "supported_parameters": ["reasoning", "tools", "structured_outputs"],
        "pricing": {
            "prompt": "0.000001",
            "completion": "0.000002",
            "input_cache_read": "0.0000001",
        },
    },
]


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path: Path):
    """Point the store at a temp dir and stub the OpenRouter catalog fetch."""
    monkeypatch.setattr(Config, "config_dir", staticmethod(lambda: tmp_path))
    monkeypatch.setattr(mr, "_fetch_catalog", lambda *_a, **_k: FAKE_CATALOG)
    # Keep litellm's global cost table clean between tests.
    for mid in ("openrouter/z-ai/glm-test", "openrouter/z-ai/glm-other"):
        litellm.model_cost.pop(mid, None)
    yield
    for mid in ("openrouter/z-ai/glm-test", "openrouter/z-ai/glm-other"):
        litellm.model_cost.pop(mid, None)
    # Restore seeds in case a test overrode/deleted one in the global cost table.
    for mid, info in mr.SEED_MODELS.items():
        mr._register(mid, info)


def test_sanitize_whitelists_and_coerces() -> None:
    clean = mr.sanitize_model_info(
        {
            "litellm_provider": "openrouter",
            "max_input_tokens": "1000",  # coerced to int
            "input_cost_per_token": "0.5",  # coerced to float
            "supports_reasoning": 1,  # coerced to bool
            "evil_field": "dropped",  # not whitelisted
            "max_output_tokens": "not-a-number",  # unparseable -> skipped
        }
    )
    assert clean["max_input_tokens"] == 1000
    assert clean["input_cost_per_token"] == 0.5
    assert clean["supports_reasoning"] is True
    assert "evil_field" not in clean
    assert "max_output_tokens" not in clean
    assert clean["mode"] == "chat"  # defaulted


def test_openrouter_mapping() -> None:
    info = mr.fetch_openrouter_info("openrouter/z-ai/glm-test")
    assert info is not None
    assert info["max_input_tokens"] == 200000
    assert info["max_output_tokens"] == 8192
    assert info["input_cost_per_token"] == 1e-6
    assert info["output_cost_per_token"] == 2e-6
    assert info["cache_read_input_token_cost"] == 1e-7
    assert info["supports_reasoning"] is True
    assert info["supports_function_calling"] is True
    assert info["supports_response_schema"] is True
    assert info["supports_prompt_caching"] is True
    assert info["supports_vision"] is False  # text-only modality


def test_register_persist_and_delete() -> None:
    info = mr.fetch_openrouter_info("openrouter/z-ai/glm-test")
    assert info is not None
    mr.register_and_persist("openrouter/z-ai/glm-test", info)

    # Live in litellm and on disk.
    assert mr.is_registered("openrouter/z-ai/glm-test")
    assert "openrouter/z-ai/glm-test" in mr.load_custom_models()

    ids = {r["model_id"]: r["source"] for r in mr.list_models()}
    assert ids["openrouter/z-ai/glm-test"] == "custom"
    assert ids["openrouter/z-ai/glm-5.2"] == "builtin"  # seed always present

    assert mr.delete_model("openrouter/z-ai/glm-test") is True
    assert "openrouter/z-ai/glm-test" not in mr.load_custom_models()
    # Deleting an unknown / seed model returns False (seeds aren't in the store).
    assert mr.delete_model("openrouter/z-ai/glm-5.2") is False


def test_lookup_sources() -> None:
    assert mr.lookup_model_info("openrouter/z-ai/glm-test")["source"] == "openrouter"
    assert mr.lookup_model_info("myproxy/foo")["source"] == "manual"


def test_ensure_registered_openrouter_only() -> None:
    # openrouter unknown -> auto-registered + persisted
    mr.ensure_registered("openrouter/z-ai/glm-test")
    assert mr.is_registered("openrouter/z-ai/glm-test")
    # non-openrouter unknown -> left alone
    mr.ensure_registered("myproxy/foo")
    assert not mr.is_registered("myproxy/foo")


def test_models_api_roundtrip() -> None:
    client = TestClient(create_app())

    # Seed is listed.
    seed = client.get("/api/models").json()
    assert any(r["model_id"] == "openrouter/z-ai/glm-5.2" for r in seed)

    # Auto-fill from OpenRouter.
    lk = client.post("/api/models/lookup", json={"model_id": "openrouter/z-ai/glm-test"}).json()
    assert lk["source"] == "openrouter"
    assert lk["model_info"]["supports_reasoning"] is True

    # Register -> persisted + listed as custom.
    reg = client.post(
        "/api/models",
        json={"model_id": "openrouter/z-ai/glm-test", "model_info": lk["model_info"]},
    )
    assert reg.status_code == 200
    assert reg.json()["source"] == "custom"
    listed = {r["model_id"]: r["source"] for r in client.get("/api/models").json()}
    assert listed["openrouter/z-ai/glm-test"] == "custom"

    # Delete custom, and confirm builtins are protected.
    assert client.delete("/api/models/openrouter/z-ai/glm-test").status_code == 200
    assert client.delete("/api/models/openrouter/z-ai/glm-5.2").status_code == 404


def test_sanitize_rejects_non_finite_and_negative() -> None:
    clean = mr.sanitize_model_info(
        {
            "litellm_provider": "openrouter",
            "input_cost_per_token": float("inf"),
            "output_cost_per_token": float("nan"),
            "cache_read_input_token_cost": -0.5,
            "max_input_tokens": -10,
        }
    )
    assert "input_cost_per_token" not in clean  # Inf dropped
    assert "output_cost_per_token" not in clean  # NaN dropped
    assert "cache_read_input_token_cost" not in clean  # negative dropped
    assert "max_input_tokens" not in clean  # negative dropped
    assert clean["litellm_provider"] == "openrouter"


def test_persisted_store_is_valid_json_even_with_hostile_input() -> None:
    # A non-finite cost must never reach disk as `Infinity`/`NaN` (invalid JSON that
    # would make the whole store unreadable). sanitize strips it before persistence.
    mr.register_and_persist(
        "openrouter/z-ai/glm-test",
        {"litellm_provider": "openrouter", "input_cost_per_token": float("inf")},
    )
    raw = (Config.config_dir() / "custom_models.json").read_text()
    json.loads(raw)  # strict parse — raises if Infinity/NaN were written
    reloaded = mr.load_custom_models()["openrouter/z-ai/glm-test"]
    assert "input_cost_per_token" not in reloaded


def test_false_and_zero_preserved_through_persist() -> None:
    mr.register_and_persist(
        "openrouter/z-ai/glm-test",
        {
            "litellm_provider": "openrouter",
            "supports_reasoning": False,
            "input_cost_per_token": 0.0,
        },
    )
    reloaded = mr.load_custom_models()["openrouter/z-ai/glm-test"]
    assert reloaded["supports_reasoning"] is False
    assert reloaded["input_cost_per_token"] == 0.0


def test_delete_seed_override_restores_builtin_live() -> None:
    seed_id = "openrouter/z-ai/glm-5.2"
    # Override the seed with a custom entry that changes a non-capability field (pricing).
    # NOTE: a custom entry can no longer DISABLE a built-in capability — capabilities are
    # OR-merged so a False/unchecked box never clobbers a built-in True (see
    # test_custom_entry_never_disables_builtin_capability). So the override changes pricing,
    # not reasoning, to prove the entry is live.
    mr.register_and_persist(
        seed_id, {"litellm_provider": "openrouter", "input_cost_per_token": 0.00009}
    )
    assert litellm.model_cost[seed_id]["input_cost_per_token"] == 0.00009  # override is live
    assert supports_reasoning(model=seed_id) is True  # capability preserved through override
    assert {r["model_id"]: r["source"] for r in mr.list_models()}[seed_id] == "custom"

    # Deleting the override must restore the built-in seed live (original pricing back),
    # not leave litellm with no entry.
    assert mr.delete_model(seed_id) is True
    assert mr.is_registered(seed_id)
    assert supports_reasoning(model=seed_id) is True
    assert (
        litellm.model_cost[seed_id]["input_cost_per_token"]
        == mr.SEED_MODELS[seed_id]["input_cost_per_token"]
    )
    assert {r["model_id"]: r["source"] for r in mr.list_models()}[seed_id] == "builtin"


def test_custom_entry_never_disables_builtin_capability() -> None:
    """A custom entry that omits/clears a capability must NOT clobber a built-in True.

    Regression: an operator registered xai/grok-4.7 (custom, for pricing) with
    supports_function_calling=False, which overwrote litellm's built-in True and dropped
    Grok into text-only tool calling — scans then parked at waiting_for_input.
    """
    from litellm.utils import supports_function_calling

    mid = "xai/grok-4.7"
    assert supports_function_calling(model=mid) is True, "built-in should advertise fc"

    # Register a degraded custom entry (fc False, as the bad EKS entry had).
    mr._register(
        mid,
        {
            "litellm_provider": "xai",
            "mode": "chat",
            "supports_function_calling": False,
        },
    )
    assert supports_function_calling(model=mid) is True, (
        "custom entry must not disable a capability the built-in table has"
    )


def test_custom_entry_can_still_enable_capability() -> None:
    """A custom True must win — the legit 'teach litellm a new model' case."""
    from litellm.utils import supports_function_calling

    mid = "openrouter/z-ai/glm-other"
    mr._register(mid, {"litellm_provider": "openrouter", "mode": "chat"})  # unknown, no fc
    mr._register(
        mid,
        {"litellm_provider": "openrouter", "mode": "chat", "supports_function_calling": True},
    )
    assert supports_function_calling(model=mid) is True


def test_merge_applies_pricing_while_preserving_capability() -> None:
    """Non-capability fields (pricing) still take the custom value; caps only go up."""
    mid = "xai/grok-4.7"
    merged = mr._merge_preserving_capabilities(
        mid,
        {
            "litellm_provider": "xai",
            "mode": "chat",
            "input_cost_per_token": 0.000002,
            "supports_function_calling": False,
        },
    )
    assert merged["input_cost_per_token"] == 0.000002  # pricing applied
    assert merged["supports_function_calling"] is True  # capability preserved
