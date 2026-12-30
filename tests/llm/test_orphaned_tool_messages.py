"""Orphaned ``role:"tool"`` messages must never reach the provider.

A ``role:"tool"`` message is only valid when its ``tool_call_id`` matches an ``id`` in an
earlier assistant message's ``tool_calls``. Older checkpoints and parent-inherited context
could carry tool messages with a missing/unmatched id, which providers reject (OpenRouter
400: "tool messages must include a non-empty string tool_call_id"). ``_prepare_messages``
repairs those in place, demoting the orphan to a plain ``user`` message.
"""

import pytest

from penthound.llm.config import LLMConfig
from penthound.llm.llm import LLM, _repair_orphaned_tool_messages


@pytest.fixture(autouse=True)
def _model_env(monkeypatch):
    monkeypatch.setenv("PENTHOUND_LLM", "openai/gpt-5")
    monkeypatch.setenv("LLM_API_KEY", "test-key")


def test_tool_message_without_id_is_demoted_to_user():
    messages = [
        {"role": "assistant", "content": "probing"},
        {"role": "tool", "content": "<tool_result>x</tool_result>"},
    ]
    repaired = _repair_orphaned_tool_messages(messages)
    assert repaired[1]["role"] == "user"
    assert "tool_call_id" not in repaired[1]
    assert repaired[1]["content"] == "<tool_result>x</tool_result>"


def test_tool_message_with_unmatched_id_is_demoted():
    messages = [
        {"role": "assistant", "content": "hi"},
        {"role": "tool", "tool_call_id": "call_ghost", "content": "orphan"},
    ]
    repaired = _repair_orphaned_tool_messages(messages)
    assert repaired[1]["role"] == "user"
    assert "tool_call_id" not in repaired[1]


def test_well_formed_tool_pair_is_untouched():
    messages = [
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "terminal_execute", "arguments": "{}"},
                }
            ],
        },
        {"role": "tool", "tool_call_id": "call_1", "content": "result"},
    ]
    repaired = _repair_orphaned_tool_messages(messages)
    assert repaired[1]["role"] == "tool"
    assert repaired[1]["tool_call_id"] == "call_1"


def test_prepare_messages_repairs_orphaned_inherited_tool_message(monkeypatch):
    llm = LLM(LLMConfig(interactive=True), agent_name=None)
    history = [
        {"role": "user", "content": "<inherited_context_from_parent>"},
        {"role": "assistant", "content": "parent was probing"},
        {"role": "tool", "content": "<tool_result>recon output</tool_result>"},
        {"role": "user", "content": "</inherited_context_from_parent>"},
    ]
    prepared = llm._prepare_messages(history)
    assert all(not (m.get("role") == "tool" and not m.get("tool_call_id")) for m in prepared), (
        "no tool message may be sent without a tool_call_id"
    )
    demoted = [m for m in prepared if m.get("content") == "<tool_result>recon output</tool_result>"]
    assert demoted
    assert demoted[0]["role"] == "user"
