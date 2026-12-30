"""Shared fixtures for the web test suite."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _default_penthound_llm(monkeypatch: pytest.MonkeyPatch) -> None:
    """Default PENTHOUND_LLM for web tests.

    Submitting a scan (or a rerun) builds an ``LLMConfig``, which requires ``PENTHOUND_LLM``
    to be set — independently of ``_validate_prerequisites``, which tests routinely mock
    off. Production always has it set; defaulting it here makes scan/rerun tests
    self-contained and deterministic instead of depending on the env leaking from an
    earlier test in collection order. Tests that specifically need it unset (e.g. the
    readiness probe) ``monkeypatch.delenv`` it in their own body, which still wins.
    """
    monkeypatch.setenv("PENTHOUND_LLM", "openai/gpt-4o")
