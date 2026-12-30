"""Reasoning-effort wiring in _build_completion_args.

Standard levels (minimal/low/medium/high) go through LiteLLM's typed
``reasoning_effort`` param. "max" is not in the OpenAI SDK's reasoning.effort enum
and LiteLLM's per-provider mapping mangles unknown levels, so it must ride along as
a raw request-body field (``extra_body``) to reach providers that support it.
"""

from __future__ import annotations

import pytest

from penthound.llm.config import LLMConfig
from penthound.llm.llm import LLM


def _llm(monkeypatch: pytest.MonkeyPatch, effort: str, *, supports: bool = True) -> LLM:
    monkeypatch.setenv("PENTHOUND_LLM", "openai/gpt-5")
    llm = LLM(LLMConfig(scan_mode="quick"), agent_name="PenthoundAgent")
    monkeypatch.setattr(llm, "_supports_reasoning", lambda: supports)
    monkeypatch.setattr(llm, "_supports_vision", lambda: True)
    llm._reasoning_effort = effort
    return llm


def test_max_effort_sent_as_raw_extra_body(monkeypatch: pytest.MonkeyPatch) -> None:
    llm = _llm(monkeypatch, "max")
    args = llm._build_completion_args([{"role": "user", "content": "hi"}])
    # not the typed param (the OpenAI SDK enum would reject "max")
    assert "reasoning_effort" not in args
    assert args["extra_body"] == {"reasoning_effort": "max"}


@pytest.mark.parametrize("effort", ["minimal", "low", "medium", "high"])
def test_standard_effort_uses_typed_param(monkeypatch: pytest.MonkeyPatch, effort: str) -> None:
    llm = _llm(monkeypatch, effort)
    args = llm._build_completion_args([{"role": "user", "content": "hi"}])
    assert args["reasoning_effort"] == effort
    assert "extra_body" not in args


def test_no_reasoning_when_model_unsupported(monkeypatch: pytest.MonkeyPatch) -> None:
    llm = _llm(monkeypatch, "max", supports=False)
    args = llm._build_completion_args([{"role": "user", "content": "hi"}])
    assert "reasoning_effort" not in args
    assert "extra_body" not in args
