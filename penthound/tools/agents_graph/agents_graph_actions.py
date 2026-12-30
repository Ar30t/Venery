import re
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from penthound.tools.registry import register_tool


def _checkpoint(scan_id: Any, force: bool = True) -> None:
    """Persist a resume checkpoint on a structural/message/terminal change.

    Forced by default (these events are rare relative to per-iteration progress).
    Never raises into tool execution.
    """
    try:
        from penthound.web.services.scan_checkpoint import maybe_checkpoint

        maybe_checkpoint(scan_id, force=force)
    except Exception:  # noqa: BLE001
        pass


_DEFAULT_GRAPH_KEY = "__default__"


def _empty_llm_stats_totals() -> dict[str, int | float]:
    return {
        "input_tokens": 0,
        "output_tokens": 0,
        "cached_tokens": 0,
        "cost": 0.0,
        "requests": 0,
    }


@dataclass
class ScanGraph:
    """In-memory agent graph and messaging state for a single scan."""

    scan_id: str | None = None
    nodes: dict[str, Any] = field(default_factory=dict)
    edges: list[dict[str, Any]] = field(default_factory=list)
    messages: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    running_agents: dict[str, threading.Thread] = field(default_factory=dict)
    instances: dict[str, Any] = field(default_factory=dict)
    states: dict[str, Any] = field(default_factory=dict)
    completed_llm_totals: dict[str, int | float] = field(default_factory=_empty_llm_stats_totals)
    root_agent_id: str | None = None
    lock: threading.RLock = field(default_factory=threading.RLock)
    # Resume checkpoint throttle (see web/services/scan_checkpoint.py). Not serialized.
    _last_checkpoint_at: float = 0.0
    _checkpoint_dirty: bool = False

    def clear(self) -> None:
        with self.lock:
            self.nodes.clear()
            self.edges.clear()
            self.messages.clear()
            self.running_agents.clear()
            self.instances.clear()
            self.states.clear()
            self.completed_llm_totals.clear()
            self.completed_llm_totals.update(_empty_llm_stats_totals())
            self.root_agent_id = None


_graphs: dict[str, ScanGraph] = {}
_graphs_registry_lock = threading.Lock()


def _scan_key(scan_id: str | None) -> str:
    if scan_id is not None:
        return scan_id

    from penthound.tools.context import get_current_scan_id

    return get_current_scan_id() or _DEFAULT_GRAPH_KEY


def get_scan_graph(scan_id: str | None = None) -> ScanGraph:
    """Return the agent graph for a scan, creating it on first use."""
    key = _scan_key(scan_id)
    with _graphs_registry_lock:
        graph = _graphs.get(key)
        if graph is None:
            graph = ScanGraph(scan_id=None if key == _DEFAULT_GRAPH_KEY else key)
            _graphs[key] = graph
        return graph


def _resolve_graph(agent_state: Any | None = None, scan_id: str | None = None) -> ScanGraph:
    if scan_id is None and agent_state is not None:
        scan_id = getattr(agent_state, "scan_id", None)
    return get_scan_graph(scan_id)


def _find_graph_for_agent(agent_id: str) -> ScanGraph | None:
    with _graphs_registry_lock:
        for graph in _graphs.values():
            if agent_id in graph.nodes:
                return graph
    return None


def reset_agent_graph(scan_id: str | None = None) -> None:
    """Clear in-memory agent graph state for a scan (call at scan start/end)."""
    get_scan_graph(scan_id).clear()


def drop_graph(scan_id: str | None = None) -> None:
    """Remove a scan's graph from the registry entirely (teardown)."""
    key = _scan_key(scan_id)
    with _graphs_registry_lock:
        _graphs.pop(key, None)


def collect_llm_stats(scan_id: str | None = None) -> dict[str, int | float]:
    """Aggregate completed + live agent LLM stats for a scan."""
    graph = get_scan_graph(scan_id)
    with graph.lock:
        totals = dict(graph.completed_llm_totals)
        active_agents = list(graph.instances.values())

    result: dict[str, int | float] = {
        "input_tokens": int(totals.get("input_tokens", 0) or 0),
        "output_tokens": int(totals.get("output_tokens", 0) or 0),
        "cached_tokens": int(totals.get("cached_tokens", 0) or 0),
        "cost": float(totals.get("cost", 0.0) or 0.0),
        "requests": int(totals.get("requests", 0) or 0),
    }

    for agent_instance in active_agents:
        if hasattr(agent_instance, "llm") and hasattr(agent_instance.llm, "_total_stats"):
            agent_stats = agent_instance.llm._total_stats
            result["input_tokens"] += agent_stats.input_tokens
            result["output_tokens"] += agent_stats.output_tokens
            result["cached_tokens"] += agent_stats.cached_tokens
            result["cost"] += agent_stats.cost
            result["requests"] += agent_stats.requests

    return result


def get_descendant_agent_ids(root_id: str, scan_id: str | None = None) -> set[str]:
    """Return all sub-agent IDs delegated from root_id (transitive)."""
    graph = get_scan_graph(scan_id)
    children: dict[str, list[str]] = {}
    with graph.lock:
        for edge in graph.edges:
            if edge.get("type") == "delegation":
                children.setdefault(edge["from"], []).append(edge["to"])

    seen: set[str] = set()
    queue = list(children.get(root_id, []))
    while queue:
        agent_id = queue.pop(0)
        if agent_id in seen:
            continue
        seen.add(agent_id)
        queue.extend(children.get(agent_id, []))
    return seen


def set_agent_graph_task(agent_id: str, task: str, scan_id: str | None = None) -> None:
    graph = get_scan_graph(scan_id)
    with graph.lock:
        node = graph.nodes.get(agent_id)
        if node is not None:
            node["task"] = task


def set_agent_graph_status(agent_id: str, status: str, scan_id: str | None = None) -> None:
    graph = get_scan_graph(scan_id)
    with graph.lock:
        node = graph.nodes.get(agent_id)
        if node is not None:
            node["status"] = status


def _snapshot_agent_llm_stats(agent: Any) -> dict[str, int | float] | None:
    if not hasattr(agent, "llm") or not hasattr(agent.llm, "_total_stats"):
        return None

    stats = agent.llm._total_stats
    return {
        "input_tokens": stats.input_tokens,
        "output_tokens": stats.output_tokens,
        "cached_tokens": stats.cached_tokens,
        "cost": stats.cost,
        "requests": stats.requests,
    }


def _finalize_agent_llm_stats(graph: ScanGraph, agent_id: str, agent: Any) -> None:
    stats = _snapshot_agent_llm_stats(agent)
    with graph.lock:
        if stats is not None:
            graph.completed_llm_totals["input_tokens"] += int(stats["input_tokens"])
            graph.completed_llm_totals["output_tokens"] += int(stats["output_tokens"])
            graph.completed_llm_totals["cached_tokens"] += int(stats["cached_tokens"])
            graph.completed_llm_totals["cost"] += float(stats["cost"])
            graph.completed_llm_totals["requests"] += int(stats["requests"])

            node = graph.nodes.get(agent_id)
            if node is not None:
                node["llm_stats"] = stats

        graph.instances.pop(agent_id, None)


def _is_whitebox_agent(graph: ScanGraph, agent_id: str) -> bool:
    agent = graph.instances.get(agent_id)
    return bool(getattr(getattr(agent, "llm_config", None), "is_whitebox", False))


def _extract_repo_tags(agent_state: Any | None) -> set[str]:
    repo_tags: set[str] = set()
    if agent_state is None:
        return repo_tags

    task_text = str(getattr(agent_state, "task", "") or "")
    for workspace_subdir in re.findall(r"/workspace/([A-Za-z0-9._-]+)", task_text):
        repo_tags.add(f"repo:{workspace_subdir.lower()}")

    for repo_name in re.findall(r"github\.com/[^/\s]+/([A-Za-z0-9._-]+)", task_text):
        normalized = repo_name.removesuffix(".git").lower()
        if normalized:
            repo_tags.add(f"repo:{normalized}")

    return repo_tags


def _load_primary_wiki_note(agent_state: Any | None = None) -> dict[str, Any] | None:
    try:
        from penthound.tools.notes.notes_actions import get_note, list_notes

        notes_result = list_notes(category="wiki")
        if not notes_result.get("success"):
            return None

        notes = notes_result.get("notes") or []
        if not notes:
            return None

        selected_note_id = None
        repo_tags = _extract_repo_tags(agent_state)
        if repo_tags:
            for note in notes:
                note_tags = note.get("tags") or []
                if not isinstance(note_tags, list):
                    continue
                normalized_note_tags = {
                    str(tag).strip().lower() for tag in note_tags if str(tag).strip()
                }
                if normalized_note_tags.intersection(repo_tags):
                    selected_note_id = note.get("note_id")
                    break

        note_id = selected_note_id or notes[0].get("note_id")
        if not isinstance(note_id, str) or not note_id:
            return None

        note_result = get_note(note_id=note_id)
        if not note_result.get("success"):
            return None

        note = note_result.get("note")
        if not isinstance(note, dict):
            return None

    except Exception:
        return None
    else:
        return note


def _inject_wiki_context_for_whitebox(graph: ScanGraph, agent_state: Any) -> None:
    if not _is_whitebox_agent(graph, agent_state.agent_id):
        return

    wiki_note = _load_primary_wiki_note(agent_state)
    if not wiki_note:
        return

    title = str(wiki_note.get("title") or "repo wiki")
    content = str(wiki_note.get("content") or "").strip()
    if not content:
        return

    max_chars = 4000
    truncated_content = content[:max_chars]
    suffix = "\n\n[truncated for context size]" if len(content) > max_chars else ""
    agent_state.add_message(
        "user",
        (
            f'<shared_repo_wiki title="{title}">\n'
            f"{truncated_content}{suffix}\n"
            "</shared_repo_wiki>"
        ),
    )


def _append_wiki_update_on_finish(
    graph: ScanGraph,
    agent_state: Any,
    agent_name: str,
    result_summary: str,
    findings: list[str] | None,
    final_recommendations: list[str] | None,
) -> None:
    if not _is_whitebox_agent(graph, agent_state.agent_id):
        return

    try:
        from penthound.tools.notes.notes_actions import append_note_content

        note = _load_primary_wiki_note(agent_state)
        if not note:
            return

        note_id = note.get("note_id")
        if not isinstance(note_id, str) or not note_id:
            return

        timestamp = datetime.now(UTC).isoformat()
        summary = " ".join(str(result_summary).split())
        if len(summary) > 1200:
            summary = f"{summary[:1197]}..."
        findings_lines = "\n".join(f"- {item}" for item in (findings or [])) or "- none"
        recommendation_lines = (
            "\n".join(f"- {item}" for item in (final_recommendations or [])) or "- none"
        )

        delta = (
            f"\n\n## Agent Update: {agent_name} ({timestamp})\n"
            f"Summary: {summary}\n\n"
            "Findings:\n"
            f"{findings_lines}\n\n"
            "Recommendations:\n"
            f"{recommendation_lines}\n"
        )
        append_note_content(note_id=note_id, delta=delta)
    except Exception:
        # Best-effort update; never block agent completion on note persistence.
        return


def _flatten_inherited_message(msg: dict[str, Any]) -> tuple[str, Any] | None:
    """Reduce a parent message to a safe ``(role, content)`` for the child's inherited block.

    The parent's native tool-calling shape — assistant turns carrying ``tool_calls`` and
    ``role:"tool"`` results linked by ``tool_call_id`` — must NOT be copied verbatim into a
    child. The child never issued those calls, so the ids are orphaned: copying a
    ``role:"tool"`` message with only ``role``/``content`` drops its ``tool_call_id``, and
    providers reject a tool message with no (or an unmatched) ``tool_call_id`` (e.g.
    OpenRouter 400 "tool messages must include a non-empty string tool_call_id"). Present the
    parent's history as plain conversation text instead: ``tool`` and any other non-chat role
    collapse to ``"user"``; ``user``/``assistant`` keep their role. Turns whose only payload
    was the tool call itself (empty text content) carry nothing useful here and are dropped.
    """
    role = msg.get("role", "user")
    content = msg.get("content", "")
    if role not in ("user", "assistant"):
        role = "user"
    if isinstance(content, str) and not content.strip():
        return None
    if isinstance(content, list) and not content:
        return None
    return role, content


def _run_agent_in_thread(
    agent: Any, state: Any, inherited_messages: list[dict[str, Any]]
) -> dict[str, Any]:
    from penthound.tools.context import set_current_scan_id

    scan_id = getattr(state, "scan_id", None)
    set_current_scan_id(scan_id)
    graph = get_scan_graph(scan_id)

    try:
        if inherited_messages:
            state.add_message("user", "<inherited_context_from_parent>")
            for msg in inherited_messages:
                flattened = _flatten_inherited_message(msg)
                if flattened is not None:
                    state.add_message(flattened[0], flattened[1])
            state.add_message("user", "</inherited_context_from_parent>")

        _inject_wiki_context_for_whitebox(graph, state)

        with graph.lock:
            parent_info = graph.nodes.get(state.parent_id, {})
        parent_name = parent_info.get("name", "Unknown Parent")

        context_status = (
            "inherited conversation context from your parent for background understanding"
            if inherited_messages
            else "started with a fresh context"
        )
        wiki_memory_instruction = ""
        if getattr(getattr(agent, "llm_config", None), "is_whitebox", False):
            wiki_memory_instruction = (
                '\n        - White-box memory (recommended): call list_notes(category="wiki") and then '
                "get_note(note_id=...) before substantive work (including terminal scans)"
                "\n        - Reuse one repo wiki note where possible and avoid duplicates"
                '\n        - Before agent_finish, call list_notes(category="wiki") + get_note(note_id=...) again, then append a short scope delta via update_note (new routes/sinks, scanner results, dynamic follow-ups)'
                "\n        - If terminal output contains `command not found` or shell parse errors, correct and rerun before using the result"
                "\n        - Use ASCII-only shell commands; if a command includes unexpected non-ASCII characters, rerun with a clean ASCII command"
                "\n        - Keep AST artifacts bounded: target relevant paths and avoid whole-repo generic function dumps"
                "\n        - Source-aware tooling is advisory: choose semgrep/AST/tree-sitter/gitleaks/trivy when relevant, do not force static steps for purely dynamic validation tasks"
            )

        task_xml = f"""<agent_delegation>
    <identity>
        ⚠️ You are NOT your parent agent. You are a NEW, SEPARATE sub-agent (not root).

        Your Info: {state.agent_name} ({state.agent_id})
        Parent Info: {parent_name} ({state.parent_id})
    </identity>

    <your_task>{state.task}</your_task>

    <instructions>
        - You have {context_status}
        - Inherited context is for BACKGROUND ONLY - don't continue parent's work
        - Maintain strict self-identity: never speak as or for your parent
        - Do not merge your conversation with the parent's;
        - Do not claim parent's actions or messages as your own
        - Focus EXCLUSIVELY on your delegated task above
        - Work independently with your own approach
        - Use agent_finish when complete to report back to parent
        - You are a SPECIALIST for this specific task
        - You share the same container as other agents but have your own tool server instance
        - All agents share /workspace directory and proxy history for better collaboration
        - You can see files created by other agents and proxy traffic from previous work
        - Build upon previous work but focus on your specific delegated task
{wiki_memory_instruction}
    </instructions>
</agent_delegation>"""

        state.add_message("user", task_xml)

        with graph.lock:
            graph.states[state.agent_id] = state
            node = graph.nodes.get(state.agent_id)
            if node is not None:
                node["state"] = state.model_dump()

        import asyncio

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            result = loop.run_until_complete(agent.agent_loop(state.task))
        finally:
            loop.close()

    except Exception as e:
        with graph.lock:
            node = graph.nodes.get(state.agent_id)
            if node is not None:
                node["status"] = "error"
                node["finished_at"] = datetime.now(UTC).isoformat()
                node["result"] = {"error": str(e)}
            graph.running_agents.pop(state.agent_id, None)
        _finalize_agent_llm_stats(graph, state.agent_id, agent)
        _checkpoint(scan_id)
        raise
    else:
        with graph.lock:
            node = graph.nodes.get(state.agent_id)
            if node is not None:
                if state.stop_requested:
                    node["status"] = "stopped"
                else:
                    node["status"] = "completed"
                node["finished_at"] = datetime.now(UTC).isoformat()
                node["result"] = result
            graph.running_agents.pop(state.agent_id, None)
        _finalize_agent_llm_stats(graph, state.agent_id, agent)
        _checkpoint(scan_id)

        return {"result": result}


def _run_resumed_agent_in_thread(agent: Any, state: Any) -> dict[str, Any]:
    """Resume a sub-agent's loop from a rehydrated state after a control-plane
    restart. Unlike ``_run_agent_in_thread`` it does NOT re-inject inherited
    context / wiki / the delegation task message — the checkpointed conversation
    already contains them — and calls ``agent_loop(resume=True)``. Terminal-node
    bookkeeping mirrors ``_run_agent_in_thread``.
    """
    import asyncio

    from penthound.tools.context import set_current_scan_id

    scan_id = getattr(state, "scan_id", None)
    set_current_scan_id(scan_id)
    graph = get_scan_graph(scan_id)

    with graph.lock:
        graph.states[state.agent_id] = state
        graph.instances[state.agent_id] = agent

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        try:
            result = loop.run_until_complete(agent.agent_loop(state.task, resume=True))
        finally:
            loop.close()
    except Exception as e:  # noqa: BLE001
        with graph.lock:
            node = graph.nodes.get(state.agent_id)
            if node is not None:
                node["status"] = "error"
                node["finished_at"] = datetime.now(UTC).isoformat()
                node["result"] = {"error": str(e)}
            graph.running_agents.pop(state.agent_id, None)
        _finalize_agent_llm_stats(graph, state.agent_id, agent)
        _checkpoint(scan_id)
        raise
    else:
        with graph.lock:
            node = graph.nodes.get(state.agent_id)
            if node is not None:
                node["status"] = "stopped" if state.stop_requested else "completed"
                node["finished_at"] = datetime.now(UTC).isoformat()
                node["result"] = result
            graph.running_agents.pop(state.agent_id, None)
        _finalize_agent_llm_stats(graph, state.agent_id, agent)
        _checkpoint(scan_id)
        return {"result": result}


@register_tool(sandbox_execution=False)
def view_agent_graph(agent_state: Any) -> dict[str, Any]:
    graph = _resolve_graph(agent_state)
    try:
        with graph.lock:
            nodes = {agent_id: dict(node) for agent_id, node in graph.nodes.items()}
            edges = [dict(edge) for edge in graph.edges]
            root_agent_id = graph.root_agent_id

        structure_lines = ["=== AGENT GRAPH STRUCTURE ==="]

        def _build_tree(agent_id: str, depth: int = 0) -> None:
            node = nodes[agent_id]
            indent = "  " * depth

            you_indicator = " ← This is you" if agent_id == agent_state.agent_id else ""

            structure_lines.append(f"{indent}* {node['name']} ({agent_id}){you_indicator}")
            structure_lines.append(f"{indent}  Task: {node['task']}")
            structure_lines.append(f"{indent}  Status: {node['status']}")

            children = [
                edge["to"]
                for edge in edges
                if edge["from"] == agent_id and edge["type"] == "delegation"
            ]

            if children:
                structure_lines.append(f"{indent}   Children:")
                for child_id in children:
                    _build_tree(child_id, depth + 2)

        if not root_agent_id and nodes:
            for agent_id, node in nodes.items():
                if node.get("parent_id") is None:
                    root_agent_id = agent_id
                    break
            if not root_agent_id:
                root_agent_id = next(iter(nodes.keys()))

        if root_agent_id and root_agent_id in nodes:
            _build_tree(root_agent_id)
        else:
            structure_lines.append("No agents in the graph yet")

        graph_structure = "\n".join(structure_lines)

        total_nodes = len(nodes)
        running_count = sum(1 for node in nodes.values() if node["status"] == "running")
        waiting_count = sum(1 for node in nodes.values() if node["status"] == "waiting")
        stopping_count = sum(1 for node in nodes.values() if node["status"] == "stopping")
        completed_count = sum(1 for node in nodes.values() if node["status"] == "completed")
        stopped_count = sum(1 for node in nodes.values() if node["status"] == "stopped")
        failed_count = sum(1 for node in nodes.values() if node["status"] in ["failed", "error"])

    except Exception as e:  # noqa: BLE001
        return {
            "error": f"Failed to view agent graph: {e}",
            "graph_structure": "Error retrieving graph structure",
        }
    else:
        return {
            "graph_structure": graph_structure,
            "summary": {
                "total_agents": total_nodes,
                "running": running_count,
                "waiting": waiting_count,
                "stopping": stopping_count,
                "completed": completed_count,
                "stopped": stopped_count,
                "failed": failed_count,
            },
        }


@register_tool(sandbox_execution=False)
def create_agent(
    agent_state: Any,
    task: str,
    name: str,
    inherit_context: bool = True,
    skills: str | None = None,
) -> dict[str, Any]:
    graph = _resolve_graph(agent_state)
    try:
        parent_id = agent_state.agent_id

        from penthound.skills import parse_skill_list, validate_requested_skills

        skill_list = parse_skill_list(skills)
        validation_error = validate_requested_skills(skill_list)
        if validation_error:
            return {
                "success": False,
                "error": validation_error,
                "agent_id": None,
            }

        from penthound.agents import PenthoundAgent
        from penthound.agents.state import AgentState
        from penthound.llm.config import LLMConfig

        with graph.lock:
            parent_agent = graph.instances.get(parent_id)

        timeout = None
        scan_mode = "deep"
        is_whitebox = False
        interactive = False
        if parent_agent and hasattr(parent_agent, "llm_config"):
            if hasattr(parent_agent.llm_config, "timeout"):
                timeout = parent_agent.llm_config.timeout
            if hasattr(parent_agent.llm_config, "scan_mode"):
                scan_mode = parent_agent.llm_config.scan_mode
            if hasattr(parent_agent.llm_config, "is_whitebox"):
                is_whitebox = parent_agent.llm_config.is_whitebox
            interactive = getattr(parent_agent.llm_config, "interactive", False)

        if is_whitebox:
            whitebox_guidance = (
                "\n\nWhite-box execution guidance (recommended when source is available):\n"
                "- Use structural AST mapping (`sg` or `tree-sitter`) where it helps source analysis; "
                "keep artifacts bounded and skip forced AST steps for purely dynamic validation tasks.\n"
                "- Keep AST output bounded: scope to relevant paths/files, avoid whole-repo "
                "generic function patterns, and cap artifact size.\n"
                '- Use shared wiki memory by calling list_notes(category="wiki") then '
                "get_note(note_id=...).\n"
                '- Before agent_finish, call list_notes(category="wiki") + get_note(note_id=...) '
                "again, reuse one repo wiki, and call update_note.\n"
                "- If terminal output contains `command not found` or shell parse errors, "
                "correct and rerun before using the result."
            )
            if "White-box execution guidance (recommended when source is available):" not in task:
                task = f"{task.rstrip()}{whitebox_guidance}"

        state = AgentState(
            task=task,
            agent_name=name,
            parent_id=parent_id,
            scan_id=getattr(agent_state, "scan_id", None),
            max_iterations=300,
            waiting_timeout=300 if interactive else 600,
        )
        llm_config = LLMConfig(
            skills=skill_list,
            timeout=timeout,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            interactive=interactive,
        )

        agent_config = {
            "llm_config": llm_config,
            "state": state,
        }

        agent = PenthoundAgent(agent_config)

        inherited_messages = []
        if inherit_context:
            inherited_messages = agent_state.get_conversation_history()

        with graph.lock:
            graph.instances[state.agent_id] = agent

        thread = threading.Thread(
            target=_run_agent_in_thread,
            args=(agent, state, inherited_messages),
            daemon=True,
            name=f"Agent-{name}-{state.agent_id}",
        )
        thread.start()
        with graph.lock:
            graph.running_agents[state.agent_id] = thread

        # New sub-agent is a structural change — checkpoint so a restart rehydrates it.
        _checkpoint(getattr(agent_state, "scan_id", None))

    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"Failed to create agent: {e}", "agent_id": None}
    else:
        return {
            "success": True,
            "agent_id": state.agent_id,
            "message": f"Agent '{name}' created and started asynchronously",
            "agent_info": {
                "id": state.agent_id,
                "name": name,
                "status": "running",
                "parent_id": parent_id,
            },
        }


@register_tool(sandbox_execution=False)
def send_message_to_agent(
    agent_state: Any,
    target_agent_id: str,
    message: str,
    message_type: Literal["query", "instruction", "information"] = "information",
    priority: Literal["low", "normal", "high", "urgent"] = "normal",
) -> dict[str, Any]:
    graph = _resolve_graph(agent_state)
    try:
        with graph.lock:
            if target_agent_id not in graph.nodes:
                return {
                    "success": False,
                    "error": f"Target agent '{target_agent_id}' not found in graph",
                    "message_id": None,
                }

            sender_id = agent_state.agent_id

            from uuid import uuid4

            message_id = f"msg_{uuid4().hex[:8]}"
            message_data = {
                "id": message_id,
                "from": sender_id,
                "to": target_agent_id,
                "content": message,
                "message_type": message_type,
                "priority": priority,
                "timestamp": datetime.now(UTC).isoformat(),
                "delivered": False,
                "read": False,
            }

            graph.messages.setdefault(target_agent_id, []).append(message_data)

            graph.edges.append(
                {
                    "from": sender_id,
                    "to": target_agent_id,
                    "type": "message",
                    "message_id": message_id,
                    "message_type": message_type,
                    "priority": priority,
                    "created_at": datetime.now(UTC).isoformat(),
                }
            )

            message_data["delivered"] = True

            target_name = graph.nodes[target_agent_id]["name"]
            sender_name = graph.nodes[sender_id]["name"]
            target_status = graph.nodes[target_agent_id]["status"]

        # Persist the queued inter-agent message so a resume preserves the inbox.
        _checkpoint(getattr(agent_state, "scan_id", None))

        return {
            "success": True,
            "message_id": message_id,
            "message": f"Message sent from '{sender_name}' to '{target_name}'",
            "delivery_status": "delivered",
            "target_agent": {
                "id": target_agent_id,
                "name": target_name,
                "status": target_status,
            },
        }

    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"Failed to send message: {e}", "message_id": None}


@register_tool(sandbox_execution=False)
def agent_finish(
    agent_state: Any,
    result_summary: str,
    findings: list[str] | None = None,
    success: bool = True,
    report_to_parent: bool = True,
    final_recommendations: list[str] | None = None,
) -> dict[str, Any]:
    graph = _resolve_graph(agent_state)
    try:
        if not hasattr(agent_state, "parent_id") or agent_state.parent_id is None:
            return {
                "agent_completed": False,
                "error": (
                    "This tool can only be used by subagents. "
                    "Root/main agents must use finish_scan instead."
                ),
                "parent_notified": False,
            }

        agent_id = agent_state.agent_id

        with graph.lock:
            if agent_id not in graph.nodes:
                return {"agent_completed": False, "error": "Current agent not found in graph"}

            agent_node = graph.nodes[agent_id]

            agent_node["status"] = "finished" if success else "failed"
            agent_node["finished_at"] = datetime.now(UTC).isoformat()
            agent_node["result"] = {
                "summary": result_summary,
                "findings": findings or [],
                "success": success,
                "recommendations": final_recommendations or [],
            }
            node_name = agent_node["name"]
            node_task = agent_node["task"]
            node_finished_at = agent_node["finished_at"]
            node_parent_id = agent_node["parent_id"]

        _append_wiki_update_on_finish(
            graph=graph,
            agent_state=agent_state,
            agent_name=node_name,
            result_summary=result_summary,
            findings=findings,
            final_recommendations=final_recommendations,
        )

        parent_notified = False

        if report_to_parent and node_parent_id:
            parent_id = node_parent_id

            findings_xml = "\n".join(
                f"        <finding>{finding}</finding>" for finding in (findings or [])
            )
            recommendations_xml = "\n".join(
                f"        <recommendation>{rec}</recommendation>"
                for rec in (final_recommendations or [])
            )

            report_message = f"""<agent_completion_report>
    <agent_info>
        <agent_name>{node_name}</agent_name>
        <agent_id>{agent_id}</agent_id>
        <task>{node_task}</task>
        <status>{"SUCCESS" if success else "FAILED"}</status>
        <completion_time>{node_finished_at}</completion_time>
    </agent_info>
    <results>
        <summary>{result_summary}</summary>
        <findings>
{findings_xml}
        </findings>
        <recommendations>
{recommendations_xml}
        </recommendations>
    </results>
</agent_completion_report>"""

            from uuid import uuid4

            with graph.lock:
                if parent_id in graph.nodes:
                    graph.messages.setdefault(parent_id, []).append(
                        {
                            "id": f"report_{uuid4().hex[:8]}",
                            "from": agent_id,
                            "to": parent_id,
                            "content": report_message,
                            "message_type": "information",
                            "priority": "high",
                            "timestamp": datetime.now(UTC).isoformat(),
                            "delivered": True,
                            "read": False,
                        }
                    )
                    parent_notified = True

        with graph.lock:
            graph.running_agents.pop(agent_id, None)

        return {
            "agent_completed": True,
            "parent_notified": parent_notified,
            "completion_summary": {
                "agent_id": agent_id,
                "agent_name": node_name,
                "task": node_task,
                "success": success,
                "findings_count": len(findings or []),
                "has_recommendations": bool(final_recommendations),
                "finished_at": node_finished_at,
            },
        }

    except Exception as e:  # noqa: BLE001
        return {
            "agent_completed": False,
            "error": f"Failed to complete agent: {e}",
            "parent_notified": False,
        }


def stop_agent(agent_id: str, scan_id: str | None = None) -> dict[str, Any]:
    if scan_id is not None:
        graph = get_scan_graph(scan_id)
    else:
        graph = _find_graph_for_agent(agent_id) or get_scan_graph()
    try:
        with graph.lock:
            if agent_id not in graph.nodes:
                return {
                    "success": False,
                    "error": f"Agent '{agent_id}' not found in graph",
                    "agent_id": agent_id,
                }

            agent_node = graph.nodes[agent_id]

            if agent_node["status"] in ["completed", "error", "failed", "stopped"]:
                return {
                    "success": True,
                    "message": f"Agent '{agent_node['name']}' was already stopped",
                    "agent_id": agent_id,
                    "previous_status": agent_node["status"],
                }

            agent_state = graph.states.get(agent_id)
            agent_instance = graph.instances.get(agent_id)
            agent_name = agent_node["name"]

        if agent_state is not None:
            agent_state.request_stop()

        if agent_instance is not None:
            if hasattr(agent_instance, "state"):
                agent_instance.state.request_stop()
            if hasattr(agent_instance, "cancel_current_execution"):
                agent_instance.cancel_current_execution()

        with graph.lock:
            agent_node["status"] = "stopping"
            agent_node["result"] = {
                "summary": "Agent stop requested by user",
                "success": False,
                "stopped_by_user": True,
            }

        try:
            from penthound.telemetry.tracer import get_global_tracer, get_tracer

            tracer = get_tracer(graph.scan_id) or get_global_tracer()
            if tracer:
                tracer.update_agent_status(agent_id, "stopping")
        except (ImportError, AttributeError):
            pass

        return {
            "success": True,
            "message": f"Stop request sent to agent '{agent_name}'",
            "agent_id": agent_id,
            "agent_name": agent_name,
            "note": "Agent will stop gracefully after current iteration",
        }

    except Exception as e:  # noqa: BLE001
        return {
            "success": False,
            "error": f"Failed to stop agent: {e}",
            "agent_id": agent_id,
        }


def send_user_message_to_agent(
    agent_id: str, message: str, scan_id: str | None = None
) -> dict[str, Any]:
    if scan_id is not None:
        graph = get_scan_graph(scan_id)
    else:
        graph = _find_graph_for_agent(agent_id) or get_scan_graph()
    try:
        from uuid import uuid4

        with graph.lock:
            if agent_id not in graph.nodes:
                return {
                    "success": False,
                    "error": f"Agent '{agent_id}' not found in graph",
                    "agent_id": agent_id,
                }

            agent_name = graph.nodes[agent_id]["name"]

            message_data = {
                "id": f"user_msg_{uuid4().hex[:8]}",
                "from": "user",
                "to": agent_id,
                "content": message,
                "message_type": "instruction",
                "priority": "high",
                "timestamp": datetime.now(UTC).isoformat(),
                "delivered": True,
                "read": False,
            }

            graph.messages.setdefault(agent_id, []).append(message_data)

        # Persist the queued user message so a resume delivers it to the agent.
        _checkpoint(graph.scan_id)

        return {
            "success": True,
            "message": f"Message sent to agent '{agent_name}'",
            "agent_id": agent_id,
            "agent_name": agent_name,
        }

    except Exception as e:  # noqa: BLE001
        return {
            "success": False,
            "error": f"Failed to send message to agent: {e}",
            "agent_id": agent_id,
        }


@register_tool(sandbox_execution=False)
def wait_for_message(
    agent_state: Any,
    reason: str = "Waiting for messages from other agents",
) -> dict[str, Any]:
    graph = _resolve_graph(agent_state)
    try:
        agent_id = agent_state.agent_id
        agent_name = agent_state.agent_name

        agent_state.enter_waiting_state()

        with graph.lock:
            node = graph.nodes.get(agent_id)
            if node is not None:
                node["status"] = "waiting"
                node["waiting_reason"] = reason

        try:
            from penthound.telemetry.tracer import get_global_tracer

            tracer = get_global_tracer()
            if tracer:
                tracer.update_agent_status(agent_id, "waiting")
        except (ImportError, AttributeError):
            pass

        _checkpoint(getattr(agent_state, "scan_id", None))

    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"Failed to enter waiting state: {e}", "status": "error"}
    else:
        return {
            "success": True,
            "status": "waiting",
            "message": f"Agent '{agent_name}' is now waiting for messages",
            "reason": reason,
            "agent_info": {
                "id": agent_id,
                "name": agent_name,
                "status": "waiting",
            },
            "resume_conditions": [
                "Message from another agent",
                "Message from user",
                "Direct communication",
                "Waiting timeout reached",
            ],
        }
