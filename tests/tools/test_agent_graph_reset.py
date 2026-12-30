"""Tests for agent graph reset and finish_scan descendant scoping."""

from types import SimpleNamespace

from penthound.tools.agents_graph import agents_graph_actions
from penthound.tools.context import set_current_scan_id
from penthound.tools.finish.finish_actions import _check_active_agents


def _reset() -> None:
    set_current_scan_id(None)
    agents_graph_actions.reset_agent_graph()


def test_reset_agent_graph_clears_root_id() -> None:
    _reset()
    graph = agents_graph_actions.get_scan_graph()
    graph.nodes["agent_old"] = {
        "id": "agent_old",
        "name": "Root Agent",
        "task": "",
        "status": "running",
        "parent_id": None,
    }
    graph.root_agent_id = "agent_old"

    _reset()

    graph = agents_graph_actions.get_scan_graph()
    assert graph.nodes == {}
    assert graph.root_agent_id is None


def test_get_descendant_agent_ids() -> None:
    _reset()
    graph = agents_graph_actions.get_scan_graph()
    graph.nodes.update(
        {
            "root": {"id": "root", "parent_id": None, "status": "running"},
            "sub1": {"id": "sub1", "parent_id": "root", "status": "running"},
            "sub2": {"id": "sub2", "parent_id": "sub1", "status": "running"},
        }
    )
    graph.edges.extend(
        [
            {"from": "root", "to": "sub1", "type": "delegation"},
            {"from": "sub1", "to": "sub2", "type": "delegation"},
        ]
    )

    descendants = agents_graph_actions.get_descendant_agent_ids("root")
    assert descendants == {"sub1", "sub2"}


def test_finish_scan_ignores_phantom_root_from_prior_scan() -> None:
    _reset()
    graph = agents_graph_actions.get_scan_graph()
    graph.nodes.update(
        {
            "agent_phantom": {
                "id": "agent_phantom",
                "name": "Root Agent",
                "task": "",
                "status": "running",
                "parent_id": None,
            },
            "agent_current": {
                "id": "agent_current",
                "name": "Root Agent",
                "task": "Current scan",
                "status": "running",
                "parent_id": None,
            },
        }
    )

    current_state = SimpleNamespace(agent_id="agent_current", parent_id=None, scan_id=None)
    result = _check_active_agents(current_state)

    assert result is None


def test_finish_scan_blocks_on_running_subagent() -> None:
    _reset()
    graph = agents_graph_actions.get_scan_graph()
    graph.nodes.update(
        {
            "agent_root": {
                "id": "agent_root",
                "name": "Root Agent",
                "task": "Scan",
                "status": "running",
                "parent_id": None,
            },
            "agent_sub": {
                "id": "agent_sub",
                "name": "Sub",
                "task": "Task",
                "status": "running",
                "parent_id": "agent_root",
            },
        }
    )
    graph.edges.append({"from": "agent_root", "to": "agent_sub", "type": "delegation"})

    current_state = SimpleNamespace(agent_id="agent_root", parent_id=None, scan_id=None)
    result = _check_active_agents(current_state)

    assert result is not None
    assert result["error"] == "agents_still_active"
    assert len(result["active_agents"]) == 1
    assert result["active_agents"][0]["id"] == "agent_sub"
