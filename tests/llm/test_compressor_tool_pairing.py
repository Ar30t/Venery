"""Compressor must never orphan a native tool-call group (P3).

Native providers reject a request where a role:"tool" message has no preceding assistant
message carrying the matching tool_call_id (and vice versa). The recent/old split point
used by compress_history must not cut such a group apart.
"""

import json
from types import SimpleNamespace

import pytest

from penthound.llm import memory_compressor
from penthound.llm.memory_compressor import (
    MAX_TOTAL_TOKENS,
    MemoryCompressor,
    _safe_split_index,
    get_message_tokens,
)


def _assistant_call(call_id):
    return {
        "role": "assistant",
        "content": "",
        "tool_calls": [
            {"id": call_id, "type": "function", "function": {"name": "t", "arguments": "{}"}}
        ],
    }


def _tool_result(call_id):
    return {"role": "tool", "tool_call_id": call_id, "content": "ok"}


def test_split_pulls_back_when_boundary_lands_on_tool_result():
    # boundary (min_recent=2) would start recent at index 2 = the tool result, leaving the
    # assistant call in old (summarized) → orphan. Must pull back to keep the pair together.
    msgs = [
        {"role": "user", "content": "start"},
        _assistant_call("c1"),
        _tool_result("c1"),
        {"role": "user", "content": "next"},
    ]
    idx = _safe_split_index(msgs, 2)
    recent = msgs[idx:]
    # the assistant call and its tool result must be on the same (recent) side
    assert _assistant_call("c1") == recent[0] or all(
        not (m["role"] == "tool" and m["tool_call_id"] == "c1") for m in msgs[:idx]
    )
    # concretely: no tool result in old side without its assistant call also in old side
    old = msgs[:idx]
    old_tool_ids = {m["tool_call_id"] for m in old if m.get("role") == "tool"}
    old_call_ids = {
        tc["id"] for m in old if m.get("role") == "assistant" for tc in m.get("tool_calls", [])
    }
    assert old_tool_ids <= old_call_ids, "orphaned tool result in summarized side"


def test_split_no_op_without_tool_messages():
    msgs = [{"role": "user", "content": f"m{i}"} for i in range(10)]
    assert _safe_split_index(msgs, 3) == 7  # plain boundary, unchanged


def test_split_keeps_everything_when_short():
    msgs = [_assistant_call("c1"), _tool_result("c1")]
    assert _safe_split_index(msgs, 5) == 0


def test_multiple_tool_results_stay_with_call():
    msgs = [
        {"role": "user", "content": "start"},
        _assistant_call("c1"),
        _tool_result("c1"),
        _tool_result("c1b"),
    ]
    idx = _safe_split_index(msgs, 1)  # would start recent at the last tool result
    old = msgs[:idx]
    old_tool_ids = {m["tool_call_id"] for m in old if m.get("role") == "tool"}
    assert old_tool_ids == set(), "tool results must not be orphaned into summarized side"


def _long_native_history(turns=20):
    history = []
    for i in range(turns):
        call = _assistant_call(f"c{i}")
        call["tool_calls"][0]["function"] = {
            "name": "terminal_execute",
            "arguments": json.dumps({"command": f"probe --target <{i}>"}),
        }
        result = {**_tool_result(f"c{i}"), "content": f"result <{i}> " + "x " * 9000}
        history += [call, result]
    return history


def _compress(monkeypatch, completion):
    monkeypatch.setattr(memory_compressor.litellm, "completion", completion)
    # Any failure in these tests is permanent; don't sleep through retries.
    monkeypatch.setattr(memory_compressor.litellm, "_should_retry", lambda _status: False)
    return MemoryCompressor(model_name="openai/gpt-4o").compress_history(_long_native_history())


def test_summarizer_sees_each_command_with_its_result(monkeypatch):
    prompts = []

    def completion(**kwargs):
        prompts.append(kwargs["messages"][0]["content"])
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="ok"))])

    _compress(monkeypatch, completion)
    summarized = [i for i in range(20) if any(f"result <{i}>" in p for p in prompts)]
    assert summarized
    for i in summarized:
        assert any(f"probe --target <{i}>" in p and f"result <{i}>" in p for p in prompts)


class _RejectedError(Exception):
    status_code = 400


def _fail(**_kwargs):
    raise _RejectedError


def _empty(**_kwargs):
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=" "))])


@pytest.mark.parametrize("completion", [_fail, _empty])
def test_failed_summary_keeps_every_message_and_still_shrinks(monkeypatch, completion):
    out = _compress(monkeypatch, completion)
    kept = json.dumps(out)
    for i in range(20):
        assert f"probe --target <{i}>" in kept
        assert f"result <{i}>" in kept
    assert sum(get_message_tokens(m, "openai/gpt-4o") for m in out) < MAX_TOTAL_TOKENS


def test_token_counting_includes_tool_calls():
    plain = {"role": "assistant", "content": ""}
    with_call = _assistant_call("c1")
    assert get_message_tokens(with_call, "gpt-4") > get_message_tokens(plain, "gpt-4")
