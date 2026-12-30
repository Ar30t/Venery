"""Clearing an optional, echoed config value (llm_api_base) removes it from the file.

Regression: llm_api_base is not a secret — the UI echoes it back — so a blank field means
"remove it". The bug was that both sides treated blank as "no change": the frontend sent
`llm_api_base || undefined` (field omitted) and the backend guarded with `if body.llm_api_base:`,
so the stored value was never dropped. The fix routes it through the ""-clears path.

This test exercises the Config.save_current mechanism the API relies on: an env var set to
"" is dropped from the persisted file, while a non-empty one is kept. (Secrets like
llm_api_key intentionally do NOT use this path — a blank means "keep" — so they're not
covered here.)
"""

import json
import os
import pathlib
import tempfile
from unittest import mock

import pytest

from penthound.config import Config


@pytest.fixture
def tmp_config(monkeypatch):
    tmpdir = pathlib.Path(tempfile.mkdtemp())
    monkeypatch.setattr(Config, "config_dir", classmethod(lambda cls: tmpdir))
    monkeypatch.delenv("LLM_API_BASE", raising=False)
    yield tmpdir
    os.environ.pop("LLM_API_BASE", None)


def _saved_env(tmpdir):
    return json.loads((tmpdir / "cli-config.json").read_text())["env"]


def test_base_url_persists_when_set(tmp_config, monkeypatch):
    monkeypatch.setenv("LLM_API_BASE", "https://proxy.internal/v1")
    Config.save_current()
    assert _saved_env(tmp_config)["LLM_API_BASE"] == "https://proxy.internal/v1"


def test_blank_base_url_is_removed_from_file(tmp_config, monkeypatch):
    # set then clear — the API path sets the env var to "" for a blanked echoed field
    monkeypatch.setenv("LLM_API_BASE", "https://proxy.internal/v1")
    Config.save_current()
    assert "LLM_API_BASE" in _saved_env(tmp_config)

    monkeypatch.setenv("LLM_API_BASE", "")  # user cleared the field
    Config.save_current()
    assert "LLM_API_BASE" not in _saved_env(tmp_config), (
        "a blank base URL must be dropped from the config file, not retained"
    )


def test_unset_base_url_keeps_prior_value(tmp_config, monkeypatch):
    # env var absent (not "") means "no change" — the stored value survives.
    monkeypatch.setenv("LLM_API_BASE", "https://proxy.internal/v1")
    Config.save_current()
    monkeypatch.delenv("LLM_API_BASE", raising=False)
    Config.save_current()
    assert _saved_env(tmp_config).get("LLM_API_BASE") == "https://proxy.internal/v1"
