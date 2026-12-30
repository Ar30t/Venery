from unittest.mock import AsyncMock, patch

import pytest

from penthound.agents.base_agent import BaseAgent
from penthound.agents.state import AgentState
from penthound.llm.config import LLMConfig


class _TestAgent(BaseAgent):
    max_iterations = 10


@pytest.mark.asyncio
async def test_interactive_root_exits_agent_loop_after_finish(monkeypatch) -> None:
    monkeypatch.setenv("PENTHOUND_LLM", "openai/gpt-5")

    agent = _TestAgent(
        {
            "llm_config": LLMConfig(interactive=True),
            "max_iterations": 10,
        }
    )
    assert agent.state.parent_id is None
    assert agent.interactive is True

    with (
        patch.object(agent, "_initialize_sandbox_and_state", AsyncMock()),
        patch.object(agent, "_process_iteration", AsyncMock(return_value=True)),
        patch("penthound.telemetry.tracer.get_global_tracer", return_value=None),
    ):
        result = await agent.agent_loop("finish task")

    assert result == {"success": True}
    assert agent.state.completed is True
    assert agent.state.is_waiting_for_input() is False


def test_should_exit_agent_loop_root_vs_subagent(monkeypatch) -> None:
    monkeypatch.setenv("PENTHOUND_LLM", "openai/gpt-5")

    root = _TestAgent(
        {
            "llm_config": LLMConfig(interactive=True),
            "max_iterations": 10,
        }
    )
    assert root._should_exit_agent_loop() is True

    child_state = AgentState(
        agent_name="Child",
        parent_id="parent-agent",
        max_iterations=10,
    )
    sub = _TestAgent(
        {
            "llm_config": LLMConfig(interactive=True),
            "state": child_state,
            "max_iterations": 10,
        }
    )
    assert sub._should_exit_agent_loop() is False
