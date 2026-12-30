"""Native tool-result feedback shape (P2).

In native mode, process_tool_invocations appends one role:"tool" message per call keyed by
tool_call_id. In text mode (tool_calls_raw=None) it keeps the single aggregated
role:"user" "Tool Results:" message. Tools are stubbed — no sandbox needed.
"""

import asyncio

import pytest

import penthound.tools.executor as executor
from penthound.agents.base_agent import _to_openai_tool_calls


@pytest.fixture(autouse=True)
def _stub_execution(monkeypatch):
    async def _fake_execute_single_tool(tool_inv, _agent_state, _tracer, _agent_id):
        name = tool_inv.get("toolName", "unknown")
        return (f"<tool_result><result>{name} ok</result></tool_result>", [], False)

    monkeypatch.setattr(executor, "_execute_single_tool", _fake_execute_single_tool)
    monkeypatch.setattr(executor, "_get_tracer_and_agent_id", lambda _s: (None, "a1"))


def test_native_mode_appends_role_tool_per_call():
    history: list = []
    invs = [
        {"toolName": "terminal_execute", "args": {"command": "id"}},
        {"toolName": "think", "args": {"thought": "hmm"}},
    ]
    raw = [
        {"id": "call-A", "toolName": "terminal_execute", "args": {"command": "id"}},
        {"id": "call-B", "toolName": "think", "args": {"thought": "hmm"}},
    ]
    asyncio.run(executor.process_tool_invocations(invs, history, None, tool_calls_raw=raw))

    assert [m["role"] for m in history] == ["tool", "tool"]
    assert history[0]["tool_call_id"] == "call-A"
    assert history[1]["tool_call_id"] == "call-B"
    assert "terminal_execute ok" in history[0]["content"]
    assert "think ok" in history[1]["content"]
    # no "Tool Results:" user aggregation in native mode
    assert all(m["role"] != "user" for m in history)


def test_text_mode_keeps_aggregated_user_message():
    history: list = []
    invs = [{"toolName": "terminal_execute", "args": {"command": "id"}}]
    asyncio.run(executor.process_tool_invocations(invs, history, None))  # tool_calls_raw=None

    assert len(history) == 1
    assert history[0]["role"] == "user"
    assert history[0]["content"].startswith("Tool Results:")
    assert "tool_call_id" not in history[0]


def test_openai_tool_calls_shape():
    raw = [{"id": "call-X", "toolName": "create_todo", "args": {"priority": "high"}}]
    calls = _to_openai_tool_calls(raw)
    assert calls == [
        {
            "id": "call-X",
            "type": "function",
            "function": {"name": "create_todo", "arguments": '{"priority": "high"}'},
        }
    ]
