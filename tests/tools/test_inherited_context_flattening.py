"""Parent context inherited by a child must not carry native tool-call structure.

A child agent never issued the parent's tool calls, so copying the parent's
``role:"tool"`` results (linked by ``tool_call_id``) or assistant ``tool_calls`` verbatim
leaves orphaned ids that providers reject. ``_run_agent_in_thread`` flattens the inherited
block to plain ``user``/``assistant`` text so no ``role:"tool"`` message is ever emitted.
"""

from penthound.llm.config import LLMConfig
from penthound.tools.agents_graph import agents_graph_actions
from penthound.tools.agents_graph.agents_graph_actions import _flatten_inherited_message


def test_flatten_tool_message_becomes_user():
    role, content = _flatten_inherited_message(
        {"role": "tool", "tool_call_id": "call_1", "content": "<tool_result>x</tool_result>"}
    )
    assert role == "user"
    assert content == "<tool_result>x</tool_result>"


def test_flatten_assistant_keeps_role_drops_tool_calls():
    role, content = _flatten_inherited_message(
        {"role": "assistant", "content": "let me probe", "tool_calls": [{"id": "call_1"}]}
    )
    assert role == "assistant"
    assert content == "let me probe"


def test_flatten_empty_tool_call_turn_is_dropped():
    pure_tool_call = {"role": "assistant", "content": "", "tool_calls": [{"id": "c"}]}
    assert _flatten_inherited_message(pure_tool_call) is None
    assert _flatten_inherited_message({"role": "tool", "content": "   "}) is None


def test_run_agent_in_thread_emits_no_orphaned_tool_role(monkeypatch):
    monkeypatch.setenv("PENTHOUND_LLM", "openai/gpt-5")
    parent_id = "parent-x"
    child_id = "child-x"
    graph = agents_graph_actions.get_scan_graph()
    graph.nodes[parent_id] = {"name": "Parent", "status": "running"}
    graph.nodes[child_id] = {"name": "Child", "status": "running"}

    class FakeState:
        def __init__(self) -> None:
            self.agent_id = child_id
            self.agent_name = "Child"
            self.parent_id = parent_id
            self.task = "child task"
            self.stop_requested = False
            self.scan_id = None
            self.messages: list[tuple[str, object]] = []

        def add_message(self, role: str, content: object) -> None:
            self.messages.append((role, content))

        def model_dump(self) -> dict[str, str]:
            return {"agent_id": self.agent_id}

    class FakeAgent:
        def __init__(self) -> None:
            self.llm_config = LLMConfig()

        async def agent_loop(self, _task: str) -> dict[str, bool]:
            return {"ok": True}

    state = FakeState()
    agent = FakeAgent()
    graph.instances[child_id] = agent

    inherited = [
        {
            "role": "assistant",
            "content": "parent probing",
            "tool_calls": [
                {
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "send_request", "arguments": "{}"},
                }
            ],
        },
        {"role": "tool", "tool_call_id": "call_1", "content": "<tool_result>recon</tool_result>"},
    ]

    result = agents_graph_actions._run_agent_in_thread(agent, state, inherited_messages=inherited)

    assert result["result"] == {"ok": True}
    roles = [role for role, _ in state.messages]
    assert "tool" not in roles, "inherited block must not emit a role:'tool' message"
    contents = [c for _, c in state.messages]
    assert "<tool_result>recon</tool_result>" in contents
    assert "parent probing" in contents
