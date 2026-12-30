import litellm
import pytest

from penthound.llm.config import LLMConfig
from penthound.llm.llm import LLM


def test_llm_does_not_modify_litellm_callbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PENTHOUND_TELEMETRY", "1")
    monkeypatch.setenv("PENTHOUND_OTEL_TELEMETRY", "1")
    monkeypatch.setattr(litellm, "callbacks", ["custom-callback"])

    llm = LLM(LLMConfig(model_name="openai/gpt-5.4"), agent_name=None)

    assert llm is not None
    assert litellm.callbacks == ["custom-callback"]
