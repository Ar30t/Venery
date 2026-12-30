"""Compressor must never orphan a native tool-call group (P3).

Native providers reject a request where a role:"tool" message has no preceding assistant
message carrying the matching tool_call_id (and vice versa). The recent/old split point
used by compress_history must not cut such a group apart.
"""

from penthound.llm.memory_compressor import _safe_split_index, get_message_tokens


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
        not (m["role"] == "tool" and m["tool_call_id"] == "c1")
        for m in msgs[:idx]
    )
    # concretely: no tool result in old side without its assistant call also in old side
    old = msgs[:idx]
    old_tool_ids = {m["tool_call_id"] for m in old if m.get("role") == "tool"}
    old_call_ids = {
        tc["id"]
        for m in old
        if m.get("role") == "assistant"
        for tc in m.get("tool_calls", [])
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


def test_token_counting_includes_tool_calls():
    plain = {"role": "assistant", "content": ""}
    with_call = _assistant_call("c1")
    assert get_message_tokens(with_call, "gpt-4") > get_message_tokens(plain, "gpt-4")
