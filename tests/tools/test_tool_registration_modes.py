import importlib
import sys
from collections.abc import Iterator
from types import ModuleType
from typing import Any

import pytest

from penthound.config import Config
from penthound.tools.registry import clear_registry


def _snapshot_tools_modules() -> dict[str, ModuleType]:
    return {
        name: module
        for name, module in sys.modules.items()
        if name == "penthound.tools" or name.startswith("penthound.tools.")
    }


def _restore_tools_modules(snapshot: dict[str, ModuleType]) -> None:
    """Restore penthound.tools.* after reload-based tests.

    Re-importing evicts modules from sys.modules and can leave parent packages
    pointing at stale submodule objects; restore both sys.modules and those
    parent attributes so later tests share one canonical module graph.
    """
    for name in list(sys.modules):
        if name == "penthound.tools" or name.startswith("penthound.tools."):
            sys.modules.pop(name, None)
    sys.modules.update(snapshot)
    for name, module in snapshot.items():
        if "." not in name:
            continue
        parent_name, attr = name.rsplit(".", 1)
        parent = sys.modules.get(parent_name)
        if parent is not None:
            setattr(parent, attr, module)


@pytest.fixture(autouse=True)
def restore_tools_modules_after_test() -> Iterator[None]:
    snapshot = _snapshot_tools_modules()
    yield
    _restore_tools_modules(snapshot)


def _empty_config_load(_cls: type[Config]) -> dict[str, dict[str, str]]:
    return {"env": {}}


def _reload_tools_module() -> ModuleType:
    clear_registry()

    for name in list(sys.modules):
        if name == "penthound.tools" or name.startswith("penthound.tools."):
            sys.modules.pop(name, None)

    return importlib.import_module("penthound.tools")


def test_non_sandbox_registers_agents_graph_but_not_browser_or_web_search_when_disabled(
    monkeypatch: Any,
) -> None:
    monkeypatch.setenv("PENTHOUND_SANDBOX_MODE", "false")
    monkeypatch.setenv("PENTHOUND_DISABLE_BROWSER", "true")
    monkeypatch.delenv("PERPLEXITY_API_KEY", raising=False)
    monkeypatch.setattr(Config, "load", classmethod(_empty_config_load))

    tools = _reload_tools_module()
    names = set(tools.get_tool_names())

    assert "create_agent" in names
    assert "browser_action" not in names
    assert "web_search" not in names


def test_sandbox_registers_sandbox_tools_but_not_non_sandbox_tools(
    monkeypatch: Any,
) -> None:
    monkeypatch.setenv("PENTHOUND_SANDBOX_MODE", "true")
    monkeypatch.setenv("PENTHOUND_DISABLE_BROWSER", "true")
    monkeypatch.delenv("PERPLEXITY_API_KEY", raising=False)
    monkeypatch.setattr(Config, "load", classmethod(_empty_config_load))

    tools = _reload_tools_module()
    names = set(tools.get_tool_names())

    assert "terminal_execute" in names
    assert "python_action" in names
    assert "list_requests" in names
    assert "create_agent" not in names
    assert "finish_scan" not in names
    assert "load_skill" not in names
    assert "browser_action" not in names
    assert "web_search" not in names


def test_load_skill_import_does_not_register_create_agent_in_sandbox(
    monkeypatch: Any,
) -> None:
    monkeypatch.setenv("PENTHOUND_SANDBOX_MODE", "true")
    monkeypatch.setenv("PENTHOUND_DISABLE_BROWSER", "true")
    monkeypatch.delenv("PERPLEXITY_API_KEY", raising=False)
    monkeypatch.setattr(Config, "load", classmethod(_empty_config_load))

    clear_registry()
    for name in list(sys.modules):
        if name == "penthound.tools" or name.startswith("penthound.tools."):
            sys.modules.pop(name, None)

    load_skill_module = importlib.import_module("penthound.tools.load_skill.load_skill_actions")
    registry = importlib.import_module("penthound.tools.registry")

    names_before = set(registry.get_tool_names())
    assert "load_skill" not in names_before
    assert "create_agent" not in names_before

    state_type = type(
        "DummyState",
        (),
        {
            "agent_id": "agent_test",
            "context": {},
            "update_context": lambda self, key, value: self.context.__setitem__(key, value),
        },
    )
    result = load_skill_module.load_skill(state_type(), "nmap")

    names_after = set(registry.get_tool_names())
    assert "create_agent" not in names_after
    assert result["success"] is False
