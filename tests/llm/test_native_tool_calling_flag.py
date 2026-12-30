"""PENTHOUND_NATIVE_TOOL_CALLING resolution (P3 auto-detect).

Native tool calling is auto-detected from the model's function-calling capability. The env
var is a tri-state OVERRIDE: unset → auto (decide by capability); true/1/yes/on → force on;
false/0/no/off → force off. LLMConfig stores the override; LLM resolves the effective mode.
"""

import pytest

from penthound.llm.config import LLMConfig, _parse_tristate
from penthound.llm.llm import LLM


@pytest.fixture(autouse=True)
def _model_env(monkeypatch):
    monkeypatch.setenv("PENTHOUND_LLM", "xai/grok-4.7")
    monkeypatch.setenv("LLM_API_KEY", "test-key")


# --- tri-state override parsing -------------------------------------------------


def test_override_unset_is_none(monkeypatch):
    monkeypatch.delenv("PENTHOUND_NATIVE_TOOL_CALLING", raising=False)
    assert LLMConfig().native_tool_calling_override is None


@pytest.mark.parametrize("val", ["true", "1", "yes", "on", "TRUE", "On"])
def test_override_truthy(monkeypatch, val):
    monkeypatch.setenv("PENTHOUND_NATIVE_TOOL_CALLING", val)
    assert LLMConfig().native_tool_calling_override is True


@pytest.mark.parametrize("val", ["false", "0", "no", "off", "OFF"])
def test_override_falsy(monkeypatch, val):
    monkeypatch.setenv("PENTHOUND_NATIVE_TOOL_CALLING", val)
    assert LLMConfig().native_tool_calling_override is False


@pytest.mark.parametrize("val", ["", "  ", "garbage"])
def test_override_blank_or_unknown_is_none(monkeypatch, val):
    monkeypatch.setenv("PENTHOUND_NATIVE_TOOL_CALLING", val)
    assert LLMConfig().native_tool_calling_override is None


def test_parse_tristate_unit():
    assert _parse_tristate(None) is None
    assert _parse_tristate("") is None
    assert _parse_tristate("true") is True
    assert _parse_tristate("off") is False
    assert _parse_tristate("maybe") is None


# --- resolution on LLM (override wins, else capability) -------------------------


def _llm(monkeypatch, *, supports_fc: bool):
    llm = LLM(LLMConfig(interactive=True), agent_name=None)
    monkeypatch.setattr(llm, "_supports_function_calling", lambda: supports_fc)
    return llm


def test_auto_on_when_model_supports_function_calling(monkeypatch):
    monkeypatch.delenv("PENTHOUND_NATIVE_TOOL_CALLING", raising=False)
    llm = _llm(monkeypatch, supports_fc=True)
    assert llm._resolve_native_tool_calling() is True


def test_auto_off_when_model_lacks_function_calling(monkeypatch):
    monkeypatch.delenv("PENTHOUND_NATIVE_TOOL_CALLING", raising=False)
    llm = _llm(monkeypatch, supports_fc=False)
    assert llm._resolve_native_tool_calling() is False


def test_override_on_beats_unsupported_model(monkeypatch):
    monkeypatch.setenv("PENTHOUND_NATIVE_TOOL_CALLING", "true")
    llm = _llm(monkeypatch, supports_fc=False)
    assert llm._resolve_native_tool_calling() is True


def test_override_off_beats_supported_model(monkeypatch):
    monkeypatch.setenv("PENTHOUND_NATIVE_TOOL_CALLING", "false")
    llm = _llm(monkeypatch, supports_fc=True)
    assert llm._resolve_native_tool_calling() is False
