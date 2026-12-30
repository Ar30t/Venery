"""Custom LLM model registry.

litellm resolves a model's *provider* from the `provider/...` prefix, but its
*capabilities and pricing* come from a static, hand-curated table bundled into each
release (`litellm.model_cost`). New models — especially arbitrary `openrouter/*`
ones — are usually absent, so capability/cost lookups silently return False/$0,
which disables reasoning, prompt caching, and cost tracking even though the API
call itself works.

This module lets operators register such models so litellm knows about them:

- Built-in ``SEED_MODELS`` ship known-good defaults (so nothing regresses offline).
- Operator-added models persist to ``~/.penthound/custom_models.json`` and are
  re-registered on startup.
- For ``openrouter/*`` models we can auto-fill everything from OpenRouter's live
  catalog (https://openrouter.ai/api/v1/models) — no manual pricing entry needed.
- ``ensure_registered`` auto-registers an unknown model the first time it's used.
"""

from __future__ import annotations

import contextlib
import json
import math
import tempfile
import threading
from pathlib import Path
from typing import Any

import httpx
import litellm

from penthound.config import Config


MODELS_FILENAME = "custom_models.json"
OPENROUTER_MODELS_URL = "https://openrouter.ai/api/v1/models"
_FETCH_TIMEOUT_S = 10.0

# Known-good defaults registered on every startup. These are models we've verified
# against OpenRouter's catalog but litellm doesn't ship yet. Keyed by litellm model id.
SEED_MODELS: dict[str, dict[str, Any]] = {
    "openrouter/z-ai/glm-5.2": {
        "max_input_tokens": 1_048_576,
        "max_output_tokens": 32_768,
        "input_cost_per_token": 0.00000093,
        "output_cost_per_token": 0.000003,
        "cache_read_input_token_cost": 0.00000018,
        "litellm_provider": "openrouter",
        "mode": "chat",
        "supports_reasoning": True,
        "supports_function_calling": True,
        "supports_response_schema": True,
        "supports_prompt_caching": True,
    },
}

# Fields we recognise on a litellm model_info dict. Everything else is dropped so a
# malformed request can't inject arbitrary keys into litellm's cost table.
_NUMERIC_FIELDS = (
    "max_input_tokens",
    "max_output_tokens",
    "max_tokens",
)
_COST_FIELDS = (
    "input_cost_per_token",
    "output_cost_per_token",
    "cache_read_input_token_cost",
)
_BOOL_FIELDS = (
    "supports_reasoning",
    "supports_function_calling",
    "supports_response_schema",
    "supports_vision",
    "supports_prompt_caching",
)
_STR_FIELDS = ("litellm_provider", "mode")

_lock = threading.Lock()
# Mutable holder (not a bare module global) so the fetch can cache without `global`.
_catalog_cache: dict[str, list[dict[str, Any]]] = {}


# --------------------------------------------------------------------------- #
# Persistence
# --------------------------------------------------------------------------- #
def _models_file() -> Any:
    return Config.config_dir() / MODELS_FILENAME


def load_custom_models() -> dict[str, dict[str, Any]]:
    """Return operator-registered models from disk ({model_id: model_info})."""
    path = _models_file()
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): sanitize_model_info(v) for k, v in data.items() if isinstance(v, dict)}


def save_custom_models(models: dict[str, dict[str, Any]]) -> bool:
    """Persist the full operator-registered model map to disk (atomically).

    Writes to a temp file in the same dir then os.replace()s it in, so a concurrent
    reader never observes a truncated/partial file (load_custom_models has no lock).
    mkstemp creates the temp 0o600, which os.replace preserves. allow_nan=False makes
    a stray non-finite value fail this write loudly instead of persisting invalid JSON
    that would make the whole store unreadable.
    """
    cfg_dir = Config.config_dir()
    try:
        cfg_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=cfg_dir, prefix=".custom_models.", suffix=".tmp")
        tmp_path = Path(tmp)
        try:
            with open(fd, "w", encoding="utf-8") as f:  # noqa: PTH123 - fd from mkstemp
                json.dump(models, f, indent=2, allow_nan=False)
            tmp_path.replace(_models_file())
        except BaseException:
            with contextlib.suppress(OSError):
                tmp_path.unlink()
            raise
    except (OSError, ValueError):
        return False
    return True


def sanitize_model_info(info: dict[str, Any]) -> dict[str, Any]:
    """Coerce an untrusted model_info dict into litellm's expected shape."""
    clean: dict[str, Any] = {}
    for key in _STR_FIELDS:
        if info.get(key):
            clean[key] = str(info[key])
    for key in _NUMERIC_FIELDS:
        if info.get(key) is not None:
            with contextlib.suppress(TypeError, ValueError):
                val = int(info[key])
                if val >= 0:  # drop negative token counts
                    clean[key] = val
    for key in _COST_FIELDS:
        if info.get(key) is not None:
            with contextlib.suppress(TypeError, ValueError):
                val = float(info[key])
                if math.isfinite(val) and val >= 0:  # reject NaN/Inf/negative costs
                    clean[key] = val
    for key in _BOOL_FIELDS:
        if key in info:
            clean[key] = bool(info[key])
    clean.setdefault("mode", "chat")
    return clean


# --------------------------------------------------------------------------- #
# Registration
# --------------------------------------------------------------------------- #
def _merge_preserving_capabilities(
    model_id: str, info: dict[str, Any]
) -> dict[str, Any]:
    """Merge ``info`` onto litellm's existing entry for ``model_id`` so a custom entry
    never silently DISABLES a capability the built-in table already advertises.

    litellm.register_model replaces a model's whole model_cost entry. Operators usually
    add a custom entry just to supply pricing, leaving the capability checkboxes at their
    default (False) — which would clobber e.g. a built-in supports_function_calling=True and
    silently drop the model into text-only tool calling. So capabilities (``_BOOL_FIELDS``)
    are OR-merged: True from EITHER side wins. Non-capability fields (pricing, token limits,
    provider) still take the custom value, since supplying those is the point of the entry.
    """
    existing = litellm.model_cost.get(model_id) or {}
    merged = dict(existing)
    merged.update(info)
    for field in _BOOL_FIELDS:
        # True wins over False/absent, from either the existing entry or the new info.
        if existing.get(field) or info.get(field):
            merged[field] = True
    return merged


def _register(model_id: str, info: dict[str, Any]) -> None:
    """Register a single model with litellm (best-effort; never break startup).

    Merges onto any existing entry so a custom registration can add pricing/limits without
    turning off a capability the built-in litellm table already has. See
    _merge_preserving_capabilities.
    """
    with contextlib.suppress(Exception):
        litellm.register_model({model_id: _merge_preserving_capabilities(model_id, info)})


def register_all() -> None:
    """Register seed defaults then operator overrides. Called once at startup."""
    for model_id, info in SEED_MODELS.items():
        _register(model_id, info)
    for model_id, info in load_custom_models().items():
        _register(model_id, info)


def register_and_persist(model_id: str, info: dict[str, Any]) -> dict[str, Any]:
    """Register a model live and persist it for future runs. Returns the stored info."""
    clean = sanitize_model_info(info)
    with _lock:
        models = load_custom_models()
        models[model_id] = clean
        save_custom_models(models)
    _register(model_id, clean)
    return clean


def delete_model(model_id: str) -> bool:
    """Remove an operator-registered model. Seed defaults cannot be deleted."""
    with _lock:
        models = load_custom_models()
        if model_id not in models:
            return False
        del models[model_id]
        save_custom_models(models)
    # If this id shadowed a built-in default, restore the seed live so we don't leave
    # litellm with no entry (which would silently drop its capabilities/pricing and
    # diverge from list_models, which reports it as 'builtin' again). Otherwise drop it.
    if model_id in SEED_MODELS:
        _register(model_id, SEED_MODELS[model_id])
    else:
        litellm.model_cost.pop(model_id, None)
    return True


def is_registered(model_id: str) -> bool:
    return bool(model_id) and model_id in litellm.model_cost


def ensure_registered(model_id: str | None) -> None:
    """Auto-register an unknown model the first time it's used (best-effort).

    For ``openrouter/*`` models we enrich from OpenRouter's catalog and persist so the
    network fetch only happens once ever. Non-openrouter unknowns are left alone —
    the operator must register them manually via the settings UI.
    """
    if not model_id or is_registered(model_id):
        return
    if not model_id.startswith("openrouter/"):
        return
    info = fetch_openrouter_info(model_id)
    if info:
        register_and_persist(model_id, info)


# --------------------------------------------------------------------------- #
# OpenRouter catalog lookup / mapping
# --------------------------------------------------------------------------- #
def _fetch_catalog(force: bool = False) -> list[dict[str, Any]]:
    cached = _catalog_cache.get("data")
    if cached is not None and not force:
        return cached
    try:
        resp = httpx.get(OPENROUTER_MODELS_URL, timeout=_FETCH_TIMEOUT_S)
        resp.raise_for_status()
        data = resp.json().get("data", [])
    except (httpx.HTTPError, ValueError, KeyError):
        return cached or []
    if isinstance(data, list):
        _catalog_cache["data"] = data
    return _catalog_cache.get("data") or []


def _map_openrouter(entry: dict[str, Any]) -> dict[str, Any]:
    """Map an OpenRouter catalog entry to a litellm model_info dict."""
    pricing = entry.get("pricing", {}) or {}
    arch = entry.get("architecture", {}) or {}
    top = entry.get("top_provider", {}) or {}
    params = set(entry.get("supported_parameters", []) or [])
    input_mods = arch.get("input_modalities", []) or []

    def _price(key: str) -> float | None:
        raw = pricing.get(key)
        try:
            return float(raw) if raw is not None else None
        except (TypeError, ValueError):
            return None

    info: dict[str, Any] = {
        "litellm_provider": "openrouter",
        "mode": "chat",
        "max_input_tokens": entry.get("context_length"),
        "max_output_tokens": top.get("max_completion_tokens") or entry.get("context_length"),
        "input_cost_per_token": _price("prompt") or 0.0,
        "output_cost_per_token": _price("completion") or 0.0,
        "supports_reasoning": bool(params & {"reasoning", "reasoning_effort", "include_reasoning"}),
        "supports_function_calling": "tools" in params,
        "supports_response_schema": bool(params & {"structured_outputs", "response_format"}),
        "supports_vision": "image" in input_mods,
    }
    cache_read = _price("input_cache_read")
    if cache_read is not None:
        info["cache_read_input_token_cost"] = cache_read
        info["supports_prompt_caching"] = True
    return sanitize_model_info(info)


def _openrouter_slug(model_id: str) -> str:
    """`openrouter/z-ai/glm-5.2` -> `z-ai/glm-5.2` (OpenRouter's own catalog id)."""
    return model_id[len("openrouter/") :] if model_id.startswith("openrouter/") else model_id


def fetch_openrouter_info(model_id: str) -> dict[str, Any] | None:
    """Look up a model in OpenRouter's live catalog and map it to litellm model_info."""
    slug = _openrouter_slug(model_id)
    for entry in _fetch_catalog():
        if entry.get("id") == slug or entry.get("canonical_slug") == slug:
            return _map_openrouter(entry)
    return None


def lookup_model_info(model_id: str) -> dict[str, Any]:
    """Propose a model_info for the settings 'Auto-fill' button (does not persist).

    Returns a mapping with `source` describing where the values came from:
    - `openrouter`: enriched from the live catalog
    - `registered`: the model is already registered (seed or custom)
    - `manual`: unknown model — caller should show an editable blank form
    """
    model_id = (model_id or "").strip()
    if model_id.startswith("openrouter/"):
        info = fetch_openrouter_info(model_id)
        if info:
            return {"model_id": model_id, "source": "openrouter", "model_info": info}
    if is_registered(model_id):
        existing = load_custom_models().get(model_id) or SEED_MODELS.get(model_id) or {}
        return {
            "model_id": model_id,
            "source": "registered",
            "model_info": sanitize_model_info(existing),
        }
    return {
        "model_id": model_id,
        "source": "manual",
        "model_info": {
            "litellm_provider": model_id.split("/")[0] if "/" in model_id else "",
            "mode": "chat",
        },
    }


def list_models() -> list[dict[str, Any]]:
    """List all explicitly registered models (seed + custom) for the settings UI."""
    custom = load_custom_models()
    rows: list[dict[str, Any]] = []
    for model_id, info in SEED_MODELS.items():
        if model_id in custom:
            continue  # operator override shadows the seed; listed below
        rows.append({"model_id": model_id, "source": "builtin", "model_info": info})
    for model_id, info in custom.items():
        rows.append({"model_id": model_id, "source": "custom", "model_info": info})
    rows.sort(key=lambda r: r["model_id"])
    return rows
