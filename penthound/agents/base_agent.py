import asyncio
import contextlib
import json
import logging
from typing import TYPE_CHECKING, Any, Optional


if TYPE_CHECKING:
    from penthound.telemetry.tracer import Tracer

from jinja2 import (
    Environment,
    FileSystemLoader,
    select_autoescape,
)

from penthound.llm import LLM, LLMConfig, LLMRequestFailedError
from penthound.llm.utils import clean_content, looks_like_tool_call_attempt
from penthound.runtime import SandboxInitializationError, SandboxUnavailableError
from penthound.tools import process_tool_invocations
from penthound.utils.resource_paths import get_penthound_resource_path

from .state import AgentState


logger = logging.getLogger(__name__)


def _checkpoint(scan_id: str | None, force: bool = False) -> None:
    """Persist a resume checkpoint for the scan. Never raises into the agent loop."""
    try:
        from penthound.web.services.scan_checkpoint import maybe_checkpoint

        maybe_checkpoint(scan_id, force=force)
    except Exception:  # noqa: BLE001
        logger.debug("checkpoint hook failed", exc_info=True)


def _to_openai_tool_calls(tool_calls_raw: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build the OpenAI ``tool_calls`` message field from native tool_calls_raw.

    Each entry is {"id","toolName","args"}; args values are already strings/JSON-strings
    (see LLM._extract_native_tool_calls), so ``arguments`` is a JSON object string.
    """
    calls: list[dict[str, Any]] = []
    for c in tool_calls_raw:
        calls.append(
            {
                "id": c.get("id"),
                "type": "function",
                "function": {
                    "name": c.get("toolName"),
                    "arguments": json.dumps(c.get("args") or {}),
                },
            }
        )
    return calls


class AgentMeta(type):
    agent_name: str
    jinja_env: Environment

    def __new__(cls, name: str, bases: tuple[type, ...], attrs: dict[str, Any]) -> type:
        new_cls = super().__new__(cls, name, bases, attrs)

        if name == "BaseAgent":
            return new_cls

        prompt_dir = get_penthound_resource_path("agents", name)

        new_cls.agent_name = name
        new_cls.jinja_env = Environment(
            loader=FileSystemLoader(prompt_dir),
            autoescape=select_autoescape(enabled_extensions=(), default_for_string=False),
        )

        return new_cls


class BaseAgent(metaclass=AgentMeta):
    max_iterations = 300
    agent_name: str = ""
    jinja_env: Environment
    default_llm_config: LLMConfig | None = None

    def __init__(self, config: dict[str, Any]):
        self.config = config

        self.local_sources = config.get("local_sources", [])
        self.connector_id = config.get("connector_id")

        if "max_iterations" in config:
            self.max_iterations = config["max_iterations"]

        self.llm_config_name = config.get("llm_config_name", "default")
        self.llm_config = config.get("llm_config", self.default_llm_config)
        if self.llm_config is None:
            raise ValueError("llm_config is required but not provided")
        state_from_config = config.get("state")
        if state_from_config is not None:
            self.state = state_from_config
        else:
            self.state = AgentState(
                agent_name="Root Agent",
                max_iterations=self.max_iterations,
            )

        if self.state.scan_id is None:
            from penthound.tools.context import get_current_scan_id

            self.state.scan_id = get_current_scan_id()

        self.interactive = getattr(self.llm_config, "interactive", False)
        if self.interactive and self.state.parent_id is None:
            self.state.waiting_timeout = 0
        self.llm = LLM(self.llm_config, agent_name=self.agent_name)

        with contextlib.suppress(Exception):
            self.llm.set_agent_identity(self.state.agent_name, self.state.agent_id)
        self._current_task: asyncio.Task[Any] | None = None
        self._force_stop = False

        from penthound.telemetry.tracer import get_global_tracer

        tracer = get_global_tracer()
        if tracer:
            tracer.log_agent_creation(
                agent_id=self.state.agent_id,
                name=self.state.agent_name,
                task=self.state.task,
                parent_id=self.state.parent_id,
            )
            if self.state.parent_id is None:
                scan_config = tracer.scan_config or {}
                exec_id = tracer.log_tool_execution_start(
                    agent_id=self.state.agent_id,
                    tool_name="scan_start_info",
                    args=scan_config,
                )
                tracer.update_tool_execution(execution_id=exec_id, status="completed", result={})

            else:
                exec_id = tracer.log_tool_execution_start(
                    agent_id=self.state.agent_id,
                    tool_name="subagent_start_info",
                    args={
                        "name": self.state.agent_name,
                        "task": self.state.task,
                        "parent_id": self.state.parent_id,
                    },
                )
                tracer.update_tool_execution(execution_id=exec_id, status="completed", result={})

        self._add_to_agents_graph()

    def _should_exit_agent_loop(self) -> bool:
        """Root agents end the scan loop on finish; sub-agents stay interactive."""
        return not self.interactive or self.state.parent_id is None

    def _add_to_agents_graph(self) -> None:
        from penthound.tools.agents_graph.agents_graph_actions import get_scan_graph

        graph = get_scan_graph(self.state.scan_id)

        node = {
            "id": self.state.agent_id,
            "name": self.state.agent_name,
            "task": self.state.task,
            "status": "running",
            "parent_id": self.state.parent_id,
            "created_at": self.state.start_time,
            "finished_at": None,
            "result": None,
            "llm_config": self.llm_config_name,
            "agent_type": self.__class__.__name__,
            "state": self.state.model_dump(),
        }

        with graph.lock:
            graph.nodes[self.state.agent_id] = node
            graph.instances[self.state.agent_id] = self
            graph.states[self.state.agent_id] = self.state

            if self.state.parent_id:
                graph.edges.append(
                    {"from": self.state.parent_id, "to": self.state.agent_id, "type": "delegation"}
                )

            graph.messages.setdefault(self.state.agent_id, [])

            if self.state.parent_id is None and graph.root_agent_id is None:
                graph.root_agent_id = self.state.agent_id

    async def agent_loop(  # noqa: PLR0912, PLR0915
        self, task: str, resume: bool = False
    ) -> dict[str, Any]:
        from penthound.telemetry.tracer import get_global_tracer

        tracer = get_global_tracer()

        try:
            await self._initialize_sandbox_and_state(task, resume=resume)
        except SandboxInitializationError as e:
            return self._handle_sandbox_error(e, tracer)

        from penthound.tools.agents_graph.agents_graph_actions import set_agent_graph_task

        set_agent_graph_task(self.state.agent_id, self.state.task, scan_id=self.state.scan_id)

        while True:
            if self._force_stop:
                self._force_stop = False
                await self._enter_waiting_state(tracer, was_cancelled=True)
                continue

            self._check_agent_messages(self.state)

            if self.state.is_waiting_for_input():
                await self._wait_for_input()
                continue

            if self.state.stop_requested:
                if tracer:
                    tracer.update_agent_status(self.state.agent_id, "stopped")
                return self.state.final_result or {"stopped": True}

            if self.state.should_stop():
                if self._should_exit_agent_loop():
                    return self.state.final_result or {}
                await self._enter_waiting_state(tracer)
                continue

            if self.state.llm_failed:
                await self._wait_for_input()
                continue

            self.state.increment_iteration()

            if (
                self.state.is_approaching_max_iterations()
                and not self.state.max_iterations_warning_sent
            ):
                self.state.max_iterations_warning_sent = True
                remaining = self.state.max_iterations - self.state.iteration
                warning_msg = (
                    f"URGENT: You are approaching the maximum iteration limit. "
                    f"Current: {self.state.iteration}/{self.state.max_iterations} "
                    f"({remaining} iterations remaining). "
                    f"Please prioritize completing your required task(s) and calling "
                    f"the appropriate finish tool (finish_scan for root agent, "
                    f"agent_finish for sub-agents) as soon as possible."
                )
                self.state.add_message("user", warning_msg)

            if self.state.iteration == self.state.max_iterations - 3:
                final_warning_msg = (
                    "CRITICAL: You have only 3 iterations left! "
                    "Your next message MUST be the tool call to the appropriate "
                    "finish tool: finish_scan if you are the root agent, or "
                    "agent_finish if you are a sub-agent. "
                    "No other actions should be taken except finishing your work "
                    "immediately."
                )
                self.state.add_message("user", final_warning_msg)

            try:
                iteration_task = asyncio.create_task(self._process_iteration(tracer))
                self._current_task = iteration_task
                should_finish = await iteration_task
                self._current_task = None

                # Resume checkpoint after each iteration (throttled): state.messages
                # is settled here, so a control-plane restart can rehydrate this agent.
                _checkpoint(self.state.scan_id)

                if should_finish is None and self.interactive:
                    await self._enter_waiting_state(tracer, text_response=True)
                    continue

                if should_finish:
                    if self._should_exit_agent_loop():
                        if not self.state.completed:
                            self.state.set_completed({"success": True})
                        if tracer:
                            tracer.update_agent_status(self.state.agent_id, "completed")
                        return self.state.final_result or {}
                    await self._enter_waiting_state(tracer, task_completed=True)
                    continue

            except asyncio.CancelledError:
                self._current_task = None
                if tracer:
                    partial_content = tracer.finalize_streaming_as_interrupted(self.state.agent_id)
                    if partial_content and partial_content.strip():
                        self.state.add_message(
                            "assistant", f"{partial_content}\n\n[ABORTED BY USER]"
                        )
                if not self.interactive:
                    raise
                await self._enter_waiting_state(tracer, error_occurred=False, was_cancelled=True)
                continue

            except LLMRequestFailedError as e:
                result = self._handle_llm_error(e, tracer)
                if result is not None:
                    return result
                continue

            except SandboxUnavailableError as e:
                error_msg = str(e)
                self.state.add_error(error_msg)
                self.state.set_completed({"success": False, "error": error_msg})
                if tracer:
                    tracer.update_agent_status(self.state.agent_id, "failed", error_msg)
                    tracer._notify_web_event("sandbox.lost", payload={"error": error_msg})
                # Fatal even for interactive/web scans — tools cannot run without a sandbox.
                raise

            except (RuntimeError, ValueError, TypeError) as e:
                if not await self._handle_iteration_error(e, tracer):
                    if not self.interactive:
                        self.state.set_completed({"success": False, "error": str(e)})
                        if tracer:
                            tracer.update_agent_status(self.state.agent_id, "failed")
                        raise
                    await self._enter_waiting_state(tracer, error_occurred=True)
                    continue

    async def _wait_for_input(self) -> None:
        if self._force_stop:
            return

        if self.state.has_waiting_timeout():
            self.state.resume_from_waiting()
            self.state.add_message("user", "Waiting timeout reached. Resuming execution.")

            from penthound.telemetry.tracer import get_global_tracer

            tracer = get_global_tracer()
            if tracer:
                tracer.update_agent_status(self.state.agent_id, "running")

            try:
                from penthound.tools.agents_graph.agents_graph_actions import get_scan_graph

                graph = get_scan_graph(self.state.scan_id)
                with graph.lock:
                    node = graph.nodes.get(self.state.agent_id)
                    if node is not None:
                        node["status"] = "running"
            except (ImportError, KeyError):
                pass

            return

        await self.state.wait_for_wake(timeout=0.5)

    async def _enter_waiting_state(
        self,
        tracer: Optional["Tracer"],
        task_completed: bool = False,
        error_occurred: bool = False,
        was_cancelled: bool = False,
        text_response: bool = False,
    ) -> None:
        self.state.enter_waiting_state()

        # Force a checkpoint on the waiting/terminal transition so a resumed agent
        # comes back in the correct (waiting) state rather than re-executing.
        _checkpoint(self.state.scan_id, force=True)

        if tracer:
            if text_response:
                tracer.update_agent_status(self.state.agent_id, "waiting_for_input")
            elif task_completed:
                tracer.update_agent_status(self.state.agent_id, "completed")
            elif error_occurred:
                tracer.update_agent_status(self.state.agent_id, "error")
            elif was_cancelled:
                tracer.update_agent_status(self.state.agent_id, "stopped")
            else:
                tracer.update_agent_status(self.state.agent_id, "stopped")

        if text_response:
            return

        if task_completed:
            self.state.add_message(
                "assistant",
                "Task completed. I'm now waiting for follow-up instructions or new tasks.",
            )
        elif error_occurred:
            self.state.add_message(
                "assistant", "An error occurred. I'm now waiting for new instructions."
            )
        elif was_cancelled:
            self.state.add_message(
                "assistant", "Execution was cancelled. I'm now waiting for new instructions."
            )
        else:
            self.state.add_message(
                "assistant",
                "Execution paused. I'm now waiting for new instructions or any updates.",
            )

    async def _initialize_sandbox_and_state(self, task: str, resume: bool = False) -> None:
        import os

        sandbox_mode = os.getenv("PENTHOUND_SANDBOX_MODE", "false").lower() == "true"
        # On resume, sandbox_id is already set (from the checkpointed state), but we
        # STILL call create_sandbox: it reattaches to the surviving pod/container by
        # label and re-registers this agent with the tool server (the fresh runtime
        # instance and the restarted control plane both lost the in-proc registration).
        # Pass local_sources=None on resume — sources are already in the sandbox's
        # /workspace, and the fresh runtime lacks the _source_copied guard so it would
        # otherwise re-copy them.
        if not sandbox_mode and (self.state.sandbox_id is None or resume):
            from penthound.runtime import get_runtime

            try:
                runtime = get_runtime(self.state.scan_id)
                sandbox_info = await runtime.create_sandbox(
                    self.state.agent_id,
                    self.state.sandbox_token,
                    None if resume else self.local_sources,
                    connector_id=self.connector_id,
                )
                self.state.sandbox_id = sandbox_info["workspace_id"]
                self.state.sandbox_token = sandbox_info["auth_token"]
                self.state.sandbox_info = sandbox_info

                if "agent_id" in sandbox_info:
                    self.state.sandbox_info["agent_id"] = sandbox_info["agent_id"]

                caido_port = sandbox_info.get("caido_port")
                if caido_port:
                    from penthound.telemetry.tracer import get_global_tracer

                    tracer = get_global_tracer()
                    if tracer:
                        tracer.caido_url = f"localhost:{caido_port}"
            except Exception as e:
                from penthound.telemetry import posthog

                posthog.error("sandbox_init_error", str(e))
                raise

        if not self.state.task:
            self.state.task = task

        if resume:
            # The task message is already in the checkpointed conversation; don't
            # duplicate it. Instead, if the process died mid-tool-execution (last
            # message is a bare assistant turn with no recorded "Tool Results:"
            # observation), inject an interrupted-observation so the agent re-verifies
            # rather than assuming the interrupted (possibly mutating) tool succeeded.
            self._inject_interrupted_tool_observation()
            return

        self.state.add_message("user", task)

    def _inject_interrupted_tool_observation(self) -> None:
        # A cleanly-parked (waiting) agent's last assistant turn is narration or a
        # "task complete/paused" note — no tool was in flight. Only an ACTIVE agent
        # whose checkpoint caught it between the assistant tool-call and the tool
        # result (e.g. a forced checkpoint mid-tool) needs the interrupted marker.
        if self.state.waiting_for_input:
            return
        messages = self.state.messages
        if not messages:
            return
        last = messages[-1]
        if last.get("role") != "assistant":
            return
        content = last.get("content")
        # A completed tool turn appends a user "Tool Results:" message (see
        # tools/executor.py). If the last turn is a bare assistant message, the tool
        # result was never recorded — the call was interrupted.
        if isinstance(content, str) and content.strip():
            self.state.add_message(
                "user",
                "Tool Results:\n\n<tool_result><result>[SYSTEM] The previous tool call was "
                "interrupted by a control-plane restart. Its result is UNKNOWN — it may have "
                "run fully, partially, or not at all. Do not assume it succeeded; re-verify the "
                "current state before retrying any mutating action.</result></tool_result>",
            )

    async def _process_iteration(self, tracer: Optional["Tracer"]) -> bool | None:
        final_response = None

        async for response in self.llm.generate(self.state.get_conversation_history()):
            final_response = response
            if tracer and response.content:
                tracer.update_streaming_content(self.state.agent_id, response.content)

        if final_response is None:
            return False

        content_stripped = (final_response.content or "").strip()

        if not content_stripped:
            corrective_message = (
                "You MUST NOT respond with empty messages. "
                "If you currently have nothing to do or say, use an appropriate tool instead:\n"
                "- Use agents_graph_actions.wait_for_message to wait for messages "
                "from user or other agents\n"
                "- Use agents_graph_actions.agent_finish if you are a sub-agent "
                "and your task is complete\n"
                "- Use finish_actions.finish_scan if you are the root/main agent "
                "and the scan is complete"
            )
            self.state.add_message("user", corrective_message)
            return False

        thinking_blocks = getattr(final_response, "thinking_blocks", None)
        # Native tool calling: store the assistant turn with structured tool_calls (OpenAI
        # shape) so the provider sees its own call on the next turn and the role:"tool"
        # results can be linked by id. Text protocol stores the call as XML in content.
        tool_calls_raw = getattr(final_response, "tool_calls_raw", None)
        if tool_calls_raw:
            self.state.add_message(
                "assistant",
                final_response.content,
                thinking_blocks=thinking_blocks,
                tool_calls=_to_openai_tool_calls(tool_calls_raw),
            )
        else:
            self.state.add_message(
                "assistant", final_response.content, thinking_blocks=thinking_blocks
            )
        if tracer:
            tracer.clear_streaming_content(self.state.agent_id)
            tracer.log_chat_message(
                content=clean_content(final_response.content),
                role="assistant",
                agent_id=self.state.agent_id,
            )

        actions = (
            final_response.tool_invocations
            if hasattr(final_response, "tool_invocations") and final_response.tool_invocations
            else []
        )

        if actions:
            self._malformed_tool_retries = 0
            return await self._execute_actions(actions, tracer, tool_calls_raw=tool_calls_raw)

        # No tool parsed. If the turn clearly *attempted* a tool call (tool-call XML
        # markers present) but nothing valid parsed — e.g. a sentence where the function
        # name belongs, or a dialect the normalizer doesn't cover — don't silently park
        # waiting for input. Feed back a corrective message and retry, exactly as a human
        # pressing Enter does today. Bounded so a persistently-botching model can't loop.
        retries = getattr(self, "_malformed_tool_retries", 0)
        if looks_like_tool_call_attempt(final_response.content or "") and retries < 3:
            self._malformed_tool_retries = retries + 1
            self.state.add_message(
                "user",
                "Your previous message looked like a tool call but could not be parsed, so "
                "NO tool ran. Re-issue it in EXACTLY this format, where the function name is "
                "a single valid tool name (an identifier like `terminal_execute` — never a "
                "sentence or description):\n"
                "<function=TOOL_NAME>\n"
                "<parameter=PARAM_NAME>VALUE</parameter>\n"
                "</function>",
            )
            return False

        self._malformed_tool_retries = 0
        return None

    async def _execute_actions(
        self,
        actions: list[Any],
        tracer: Optional["Tracer"],
        tool_calls_raw: list[dict[str, Any]] | None = None,
    ) -> bool:
        """Execute actions and return True if agent should finish.

        ``tool_calls_raw`` (native mode) carries each call's id so results can be appended
        as role:"tool" messages keyed by tool_call_id. None → text-protocol feedback.
        """
        for action in actions:
            self.state.add_action(action)

        conversation_history = self.state.get_conversation_history()

        tool_task = asyncio.create_task(
            process_tool_invocations(
                actions, conversation_history, self.state, tool_calls_raw=tool_calls_raw
            )
        )
        self._current_task = tool_task

        try:
            should_agent_finish = await tool_task
            self._current_task = None
        except asyncio.CancelledError:
            self._current_task = None
            self.state.add_error("Tool execution cancelled by user")
            raise

        self.state.messages = conversation_history

        if should_agent_finish:
            self.state.set_completed({"success": True})
            if tracer:
                tracer.update_agent_status(self.state.agent_id, "completed")
            from penthound.tools.agents_graph.agents_graph_actions import set_agent_graph_status

            set_agent_graph_status(self.state.agent_id, "completed", scan_id=self.state.scan_id)
            if not self.interactive and self.state.parent_id is None:
                return True
            return True

        return False

    def _check_agent_messages(self, state: AgentState) -> None:  # noqa: PLR0912
        try:
            from penthound.tools.agents_graph.agents_graph_actions import get_scan_graph

            graph = get_scan_graph(state.scan_id)

            agent_id = state.agent_id
            with graph.lock:
                if not agent_id or agent_id not in graph.messages:
                    return
                messages = list(graph.messages[agent_id])
                nodes = graph.nodes

            if messages:
                has_new_messages = False
                for message in messages:
                    if not message.get("read", False):
                        sender_id = message.get("from")

                        if state.is_waiting_for_input():
                            if state.llm_failed:
                                if sender_id == "user":
                                    state.resume_from_waiting()
                                    has_new_messages = True

                                    from penthound.telemetry.tracer import get_global_tracer

                                    tracer = get_global_tracer()
                                    if tracer:
                                        tracer.update_agent_status(state.agent_id, "running")
                            else:
                                state.resume_from_waiting()
                                has_new_messages = True

                                from penthound.telemetry.tracer import get_global_tracer

                                tracer = get_global_tracer()
                                if tracer:
                                    tracer.update_agent_status(state.agent_id, "running")

                        if sender_id == "user":
                            sender_name = "User"
                            state.add_message("user", message.get("content", ""))
                        else:
                            sender_name = "Unknown Agent"
                            if sender_id and sender_id in nodes:
                                sender_name = nodes[sender_id]["name"]

                            message_content = f"""<inter_agent_message>
    <delivery_notice>
        <important>You have received a message from another agent. You should acknowledge
        this message and respond appropriately based on its content. However, DO NOT echo
        back or repeat the entire message structure in your response. Simply process the
        content and respond naturally as/if needed.</important>
    </delivery_notice>
    <sender>
        <agent_name>{sender_name}</agent_name>
        <agent_id>{sender_id}</agent_id>
    </sender>
    <message_metadata>
        <type>{message.get("message_type", "information")}</type>
        <priority>{message.get("priority", "normal")}</priority>
        <timestamp>{message.get("timestamp", "")}</timestamp>
    </message_metadata>
    <content>
{message.get("content", "")}
    </content>
    <delivery_info>
        <note>This message was delivered during your task execution.
        Please acknowledge and respond if needed.</note>
    </delivery_info>
</inter_agent_message>"""
                            state.add_message("user", message_content.strip())

                        message["read"] = True

                if has_new_messages and not state.is_waiting_for_input():
                    from penthound.telemetry.tracer import get_global_tracer

                    tracer = get_global_tracer()
                    if tracer:
                        tracer.update_agent_status(agent_id, "running")

        except (AttributeError, KeyError, TypeError) as e:
            import logging

            logger = logging.getLogger(__name__)
            logger.warning(f"Error checking agent messages: {e}")
            return

    def _handle_sandbox_error(
        self,
        error: SandboxInitializationError,
        tracer: Optional["Tracer"],
    ) -> dict[str, Any]:
        error_msg = str(error.message)
        error_details = error.details
        self.state.add_error(error_msg)

        if not self.interactive:
            self.state.set_completed({"success": False, "error": error_msg})
            if tracer:
                tracer.update_agent_status(self.state.agent_id, "failed", error_msg)
                if error_details:
                    exec_id = tracer.log_tool_execution_start(
                        self.state.agent_id,
                        "sandbox_error_details",
                        {"error": error_msg, "details": error_details},
                    )
                    tracer.update_tool_execution(exec_id, "failed", {"details": error_details})
            return {"success": False, "error": error_msg, "details": error_details}

        self.state.enter_waiting_state()
        if tracer:
            tracer.update_agent_status(self.state.agent_id, "sandbox_failed", error_msg)
            if error_details:
                exec_id = tracer.log_tool_execution_start(
                    self.state.agent_id,
                    "sandbox_error_details",
                    {"error": error_msg, "details": error_details},
                )
                tracer.update_tool_execution(exec_id, "failed", {"details": error_details})

        return {"success": False, "error": error_msg, "details": error_details}

    def _handle_llm_error(
        self,
        error: LLMRequestFailedError,
        tracer: Optional["Tracer"],
    ) -> dict[str, Any] | None:
        error_msg = str(error)
        error_details = getattr(error, "details", None)
        self.state.add_error(error_msg)

        if not self.interactive:
            self.state.set_completed({"success": False, "error": error_msg})
            if tracer:
                tracer.update_agent_status(self.state.agent_id, "failed", error_msg)
                if error_details:
                    exec_id = tracer.log_tool_execution_start(
                        self.state.agent_id,
                        "llm_error_details",
                        {"error": error_msg, "details": error_details},
                    )
                    tracer.update_tool_execution(exec_id, "failed", {"details": error_details})
            return {"success": False, "error": error_msg}

        self.state.enter_waiting_state(llm_failed=True)
        if tracer:
            tracer.update_agent_status(self.state.agent_id, "llm_failed", error_msg)
            if error_details:
                exec_id = tracer.log_tool_execution_start(
                    self.state.agent_id,
                    "llm_error_details",
                    {"error": error_msg, "details": error_details},
                )
                tracer.update_tool_execution(exec_id, "failed", {"details": error_details})

        return None

    async def _handle_iteration_error(
        self,
        error: RuntimeError | ValueError | TypeError | asyncio.CancelledError,
        tracer: Optional["Tracer"],
    ) -> bool:
        error_msg = f"Error in iteration {self.state.iteration}: {error!s}"
        logger.exception(error_msg)
        self.state.add_error(error_msg)
        if tracer:
            tracer.update_agent_status(self.state.agent_id, "error")
        return True

    def cancel_current_execution(self) -> None:
        self._force_stop = True
        if self._current_task and not self._current_task.done():
            try:
                loop = self._current_task.get_loop()
                loop.call_soon_threadsafe(self._current_task.cancel)
            except RuntimeError:
                self._current_task.cancel()
        self._current_task = None
