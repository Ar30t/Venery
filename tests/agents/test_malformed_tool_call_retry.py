"""_process_iteration: a malformed tool-call attempt auto-retries instead of parking.

Previously, when the model emitted tool-call XML that could not be parsed (e.g. a
sentence where the function name belongs), the turn had no actions and the agent
parked in waiting_for_input — a human had to press Enter to un-stick it. Now the loop
feeds back a corrective message and retries (bounded), while a genuine text-only turn
still parks.
"""

from __future__ import annotations

import asyncio

from penthound.agents.base_agent import BaseAgent
from penthound.llm.llm import LLMResponse


class _StubState:
    def __init__(self) -> None:
        self.messages: list[tuple[str, str]] = []
        self.agent_id = "a1"

    def get_conversation_history(self) -> list[dict[str, object]]:
        return []

    def add_message(self, role: str, content: str, thinking_blocks=None) -> None:  # noqa: ARG002
        self.messages.append((role, content))


class _StubLLM:
    def __init__(self, content: str, tool_invocations=None) -> None:
        self._content = content
        self._ti = tool_invocations

    async def generate(self, _history):
        yield LLMResponse(content=self._content, tool_invocations=self._ti)


def _agent(content: str) -> BaseAgent:
    agent = object.__new__(BaseAgent)
    agent.state = _StubState()
    agent.llm = _StubLLM(content)
    return agent


_MALFORMED = (
    "<function name=i want to see the base_tool logic and web_auth api>"
    "<parameter=url>https://x/mcp</parameter></function>"
)


def _user_msgs(agent: BaseAgent) -> list[str]:
    return [c for r, c in agent.state.messages if r == "user"]


def test_malformed_tool_call_retries_instead_of_parking() -> None:
    agent = _agent(_MALFORMED)
    result = asyncio.run(agent._process_iteration(None))
    assert result is False  # retry — NOT None (which would park in interactive mode)
    assert any("could not be parsed" in m for m in _user_msgs(agent))


def test_plain_text_turn_still_parks() -> None:
    agent = _agent("Here is a summary of what I found; no tool needed right now.")
    result = asyncio.run(agent._process_iteration(None))
    assert result is None  # unchanged: a real text turn still waits for input
    assert _user_msgs(agent) == []


def test_malformed_retry_is_bounded() -> None:
    """After 3 consecutive botched attempts, stop auto-retrying and park (so a human
    can intervene rather than the model looping)."""
    agent = _agent(_MALFORMED)
    results = [asyncio.run(agent._process_iteration(None)) for _ in range(4)]
    assert results == [False, False, False, None]
