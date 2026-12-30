import asyncio
import json
import re
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import litellm
from jinja2 import Environment, FileSystemLoader, select_autoescape
from litellm import acompletion, completion_cost, stream_chunk_builder, supports_reasoning
from litellm.utils import (
    supports_function_calling,
    supports_prompt_caching,
    supports_vision,
)

from penthound.config import Config
from penthound.llm.config import LLMConfig
from penthound.llm.memory_compressor import MemoryCompressor, get_message_tokens
from penthound.llm.model_registry import ensure_registered, register_all
from penthound.llm.utils import (
    _truncate_to_first_function,
    fix_incomplete_tool_call,
    normalize_tool_format,
    parse_tool_invocations,
)
from penthound.skills import load_skills
from penthound.tools import get_tools_prompt
from penthound.utils.resource_paths import get_penthound_resource_path


litellm.drop_params = True
litellm.modify_params = True

# Register seed + operator-defined models so litellm knows their capabilities and
# pricing. Without this, models absent from litellm's bundled registry (common for
# arbitrary openrouter/* ids) silently lose reasoning, prompt caching, and cost
# tracking. See penthound.llm.model_registry.
register_all()

_THINKING_BLOCK_RE = re.compile(r"<think(?:ing)?[^>]*>.*?</think(?:ing)?>", re.DOTALL)
_THINKING_BLOCK_OR_OPEN_RE = re.compile(
    r"<think(?:ing)?[^>]*>.*?(?:</think(?:ing)?>|\Z)", re.DOTALL
)


def _find_end_tag_outside_thinking(content: str, end_tag: str) -> int:
    thinking_spans = [(m.start(), m.end()) for m in _THINKING_BLOCK_OR_OPEN_RE.finditer(content)]
    start = 0
    while (idx := content.find(end_tag, start)) != -1:
        if not any(s <= idx < e for s, e in thinking_spans):
            return idx
        start = idx + 1
    return -1


def _repair_orphaned_tool_messages(
    messages: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Convert ``role:"tool"`` messages that no preceding assistant call can anchor.

    A ``role:"tool"`` message is only valid when its ``tool_call_id`` matches an ``id`` in
    the ``tool_calls`` of an earlier assistant message; otherwise providers reject the whole
    request (e.g. OpenRouter 400 "tool messages must include a non-empty string
    tool_call_id"). Such orphans reach us from older checkpoints and from context inherited
    before that path was fixed. Rather than fail the turn, re-present each orphan as a plain
    ``role:"user"`` message so its content survives as context. Well-formed tool results —
    those whose id matches an assistant call we have seen — are left untouched.
    """
    known_call_ids: set[str] = set()
    repaired: list[dict[str, Any]] = []
    for msg in messages:
        role = msg.get("role")
        if role == "assistant":
            for tc in msg.get("tool_calls") or []:
                tc_id = tc.get("id") if isinstance(tc, dict) else None
                if tc_id:
                    known_call_ids.add(tc_id)
            repaired.append(msg)
            continue
        if role == "tool":
            call_id = msg.get("tool_call_id")
            if not call_id or call_id not in known_call_ids:
                demoted = {k: v for k, v in msg.items() if k != "tool_call_id"}
                demoted["role"] = "user"
                repaired.append(demoted)
                continue
        repaired.append(msg)
    return repaired


class LLMRequestFailedError(Exception):
    def __init__(self, message: str, details: str | None = None):
        super().__init__(message)
        self.message = message
        self.details = details


@dataclass
class LLMResponse:
    content: str
    tool_invocations: list[dict[str, Any]] | None = None
    thinking_blocks: list[dict[str, Any]] | None = None
    # Native tool calling only: the provider's structured tool calls, one dict per call
    # {"id": str, "toolName": str, "args": dict}. Used to build the paired assistant
    # tool_calls message + role:"tool" results (P2). None in text-protocol mode.
    tool_calls_raw: list[dict[str, Any]] | None = None


@dataclass
class RequestStats:
    input_tokens: int = 0
    output_tokens: int = 0
    cached_tokens: int = 0
    cost: float = 0.0
    requests: int = 0

    def to_dict(self) -> dict[str, int | float]:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cached_tokens": self.cached_tokens,
            "cost": round(self.cost, 4),
            "requests": self.requests,
        }


class LLM:
    def __init__(self, config: LLMConfig, agent_name: str | None = None):
        self.config = config
        # Auto-register an unknown model (e.g. a brand-new openrouter/* id) so its
        # capabilities and pricing resolve. Best-effort; persists after first use.
        ensure_registered(config.canonical_model)
        self.agent_name = agent_name
        self.agent_id: str | None = None
        self._active_skills: list[str] = list(config.skills or [])
        self._system_prompt_context: dict[str, Any] = dict(
            getattr(config, "system_prompt_context", {}) or {}
        )
        self._total_stats = RequestStats()
        self.memory_compressor = MemoryCompressor(model_name=config.litellm_model)
        # Resolve native tool calling: honor an explicit override, else auto-detect from the
        # model's function-calling capability (so Grok/Claude/GPT/GLM get it and models
        # without support — e.g. Gemini 3 today — fall back to the text protocol). Resolved
        # before the system prompt, which renders a native vs text tool_usage block.
        self.native_tool_calling = self._resolve_native_tool_calling()
        self.system_prompt = self._load_system_prompt(agent_name)

        reasoning = Config.get("penthound_reasoning_effort")
        if reasoning:
            self._reasoning_effort = reasoning
        elif config.reasoning_effort:
            self._reasoning_effort = config.reasoning_effort
        elif config.scan_mode == "quick":
            self._reasoning_effort = "medium"
        else:
            self._reasoning_effort = "high"

    def _load_system_prompt(self, agent_name: str | None) -> str:
        if not agent_name:
            return ""

        try:
            prompt_dir = get_penthound_resource_path("agents", agent_name)
            skills_dir = get_penthound_resource_path("skills")
            env = Environment(
                loader=FileSystemLoader([prompt_dir, skills_dir]),
                autoescape=select_autoescape(enabled_extensions=(), default_for_string=False),
            )

            skills_to_load = self._get_skills_to_load()
            skill_content = load_skills(skills_to_load)
            env.globals["get_skill"] = lambda name: skill_content.get(name, "")

            result = env.get_template("system_prompt.jinja").render(
                get_tools_prompt=get_tools_prompt,
                loaded_skill_names=list(skill_content.keys()),
                interactive=self.config.interactive,
                native_tool_calling=self.native_tool_calling,
                system_prompt_context=self._system_prompt_context,
                **skill_content,
            )
            return str(result)
        except Exception:  # noqa: BLE001
            return ""

    def _get_skills_to_load(self) -> list[str]:
        ordered_skills = [*self._active_skills]
        ordered_skills.append(f"scan_modes/{self.config.scan_mode}")
        if self.config.is_whitebox:
            ordered_skills.append("coordination/source_aware_whitebox")
            ordered_skills.append("custom/source_aware_sast")

        deduped: list[str] = []
        seen: set[str] = set()
        for skill_name in ordered_skills:
            if skill_name not in seen:
                deduped.append(skill_name)
                seen.add(skill_name)

        return deduped

    def add_skills(self, skill_names: list[str]) -> list[str]:
        added: list[str] = []
        for skill_name in skill_names:
            if not skill_name or skill_name in self._active_skills:
                continue
            self._active_skills.append(skill_name)
            added.append(skill_name)

        if not added:
            return []

        updated_prompt = self._load_system_prompt(self.agent_name)
        if updated_prompt:
            self.system_prompt = updated_prompt

        return added

    def set_agent_identity(self, agent_name: str | None, agent_id: str | None) -> None:
        if agent_name:
            self.agent_name = agent_name
        if agent_id:
            self.agent_id = agent_id

    def set_system_prompt_context(self, context: dict[str, Any] | None) -> None:
        self._system_prompt_context = dict(context or {})
        updated_prompt = self._load_system_prompt(self.agent_name)
        if updated_prompt:
            self.system_prompt = updated_prompt

    async def generate(
        self, conversation_history: list[dict[str, Any]]
    ) -> AsyncIterator[LLMResponse]:
        messages = self._prepare_messages(conversation_history)
        max_retries = int(Config.get("penthound_llm_max_retries") or "5")

        for attempt in range(max_retries + 1):
            try:
                async for response in self._stream(messages):
                    yield response
                return  # noqa: TRY300
            except Exception as e:  # noqa: BLE001
                if attempt >= max_retries or not self._should_retry(e):
                    self._raise_error(e)
                wait = min(90, 2 * (2**attempt))
                await asyncio.sleep(wait)

    async def _stream(self, messages: list[dict[str, Any]]) -> AsyncIterator[LLMResponse]:
        accumulated = ""
        chunks: list[Any] = []
        done_streaming = 0

        self._total_stats.requests += 1
        timeout = self.config.timeout
        response = await asyncio.wait_for(
            acompletion(**self._build_completion_args(messages), stream=True),
            timeout=timeout,
        )

        async_iter = response.__aiter__()
        while True:
            try:
                chunk = await asyncio.wait_for(async_iter.__anext__(), timeout=timeout)
            except StopAsyncIteration:
                break
            chunks.append(chunk)
            if done_streaming:
                done_streaming += 1
                if getattr(chunk, "usage", None) or done_streaming > 5:
                    break
                continue
            delta = self._get_chunk_content(chunk)
            if delta:
                accumulated += delta
                # Text protocol only: cut the stream as soon as a tool call closes, so the
                # model can't keep generating past its first call. Native tool calls have no
                # text end tag — they're drained fully and read from message.tool_calls.
                if not self.native_tool_calling:
                    check_content = _THINKING_BLOCK_OR_OPEN_RE.sub("", accumulated)
                    if (
                        "</function>" in check_content
                        or "</invoke>" in check_content
                        or "</tool_call>" in check_content
                        or "</xai:function_call>" in check_content
                    ):
                        end_tag = (
                            "</function>"
                            if "</function>" in check_content
                            else "</invoke>"
                            if "</invoke>" in check_content
                            else "</tool_call>"
                            if "</tool_call>" in check_content
                            else "</xai:function_call>"
                        )
                        pos = _find_end_tag_outside_thinking(accumulated, end_tag)
                        accumulated = accumulated[: pos + len(end_tag)]
                        yield LLMResponse(content=accumulated)
                        done_streaming = 1
                        continue
                yield LLMResponse(content=accumulated)

        # stream_chunk_builder reassembles the streamed chunks for usage accounting; it can
        # raise (litellm "Error building chunks for logging/streaming usage calculation")
        # on malformed/inconsistent chunk sequences, notably with tool-call + reasoning
        # deltas. That's a metrics helper — never let it fail the whole turn. On failure we
        # lose usage stats for this request and, in native mode, fall back to reading tool
        # calls straight off the raw chunk deltas.
        built = None
        if chunks:
            try:
                built = stream_chunk_builder(chunks)
            except Exception:  # noqa: BLE001
                built = None
        if built is not None:
            self._update_usage_stats(built)

        if self.native_tool_calling:
            tool_calls_raw = self._extract_native_tool_calls(built)
            if not tool_calls_raw:
                # built was unavailable/failed, or carried no calls — try the raw deltas.
                tool_calls_raw = self._tool_calls_from_chunks(chunks)
            accumulated = _THINKING_BLOCK_RE.sub("", accumulated)
            yield LLMResponse(
                content=accumulated,
                tool_invocations=(
                    [{"toolName": c["toolName"], "args": c["args"]} for c in tool_calls_raw]
                    if tool_calls_raw
                    else None
                ),
                tool_calls_raw=tool_calls_raw or None,
                thinking_blocks=self._extract_thinking(chunks),
            )
            return

        accumulated = _THINKING_BLOCK_RE.sub("", accumulated)
        accumulated = normalize_tool_format(accumulated)
        accumulated = fix_incomplete_tool_call(_truncate_to_first_function(accumulated))

        yield LLMResponse(
            content=accumulated,
            tool_invocations=parse_tool_invocations(accumulated),
            thinking_blocks=self._extract_thinking(chunks),
        )

    def _prepare_messages(self, conversation_history: list[dict[str, Any]]) -> list[dict[str, Any]]:
        messages = [{"role": "system", "content": self.system_prompt}]

        if self.agent_name:
            messages.append(
                {
                    "role": "user",
                    "content": (
                        f"\n\n<agent_identity>\n"
                        f"<meta>Internal metadata: do not echo or reference.</meta>\n"
                        f"<agent_name>{self.agent_name}</agent_name>\n"
                        f"<agent_id>{self.agent_id}</agent_id>\n"
                        f"</agent_identity>\n\n"
                    ),
                }
            )

        reserved_tokens = sum(
            get_message_tokens(msg, self.config.litellm_model) for msg in messages
        )
        compressed = list(
            self.memory_compressor.compress_history(conversation_history, reserved_tokens)
        )
        conversation_history.clear()
        conversation_history.extend(compressed)
        messages.extend(compressed)

        if messages[-1].get("role") == "assistant" and not self.config.interactive:
            messages.append({"role": "user", "content": "<meta>Continue the task.</meta>"})

        messages = _repair_orphaned_tool_messages(messages)

        if self._is_anthropic() and self.config.enable_prompt_caching:
            messages = self._add_cache_control(messages)

        return messages

    def _build_completion_args(self, messages: list[dict[str, Any]]) -> dict[str, Any]:
        if not self._supports_vision():
            messages = self._strip_images(messages)

        args: dict[str, Any] = {
            "model": self.config.litellm_model,
            "messages": messages,
            "timeout": self.config.timeout,
            "stream_options": {"include_usage": True},
        }

        if self.config.api_key:
            args["api_key"] = self.config.api_key
        if self.config.api_base:
            args["api_base"] = self.config.api_base

        # Native tool calling: hand the provider structured tool schemas so it returns
        # message.tool_calls instead of the text <function=…> protocol. Required for models
        # that don't emit the text format (xAI/Grok). Gated — off keeps the text protocol.
        if self.native_tool_calling:
            from penthound.tools.schema_json import tool_json_schemas

            schemas = tool_json_schemas()
            if schemas:
                args["tools"] = schemas
                args["tool_choice"] = "auto"

        if self._supports_reasoning():
            if self._reasoning_effort == "max":
                # "max" is not in the OpenAI SDK's reasoning.effort enum, and LiteLLM's
                # per-provider mapping collapses/rejects unknown levels — so send it as a
                # raw request-body field. Providers that support "max" honor it; providers
                # that don't reject the request (so it stays opt-in, per provider support).
                extra_body = dict(args.get("extra_body") or {})
                extra_body["reasoning_effort"] = "max"
                args["extra_body"] = extra_body
            else:
                args["reasoning_effort"] = self._reasoning_effort

        return args

    def _get_chunk_content(self, chunk: Any) -> str:
        if chunk.choices and hasattr(chunk.choices[0], "delta"):
            return getattr(chunk.choices[0].delta, "content", "") or ""
        return ""

    def _extract_native_tool_calls(self, built: Any) -> list[dict[str, Any]]:
        """Read structured tool calls off the assembled response (native mode).

        Returns one dict per call: {"id", "toolName", "args"}. ``function.arguments`` is a
        JSON string; a non-dict or unparsable body yields empty args (the tool then runs
        with no args and can report/retry) rather than dropping the call.
        """
        calls: list[dict[str, Any]] = []
        if built is None or not getattr(built, "choices", None):
            return calls
        message = getattr(built.choices[0], "message", None)
        tool_calls = getattr(message, "tool_calls", None) if message else None
        if not tool_calls:
            return calls

        for i, tc in enumerate(tool_calls):
            fn = getattr(tc, "function", None)
            name = getattr(fn, "name", None) if fn else None
            if not name:
                continue
            args = self._parse_tool_args(getattr(fn, "arguments", None))
            call_id = getattr(tc, "id", None) or f"call_{i}"
            calls.append({"id": call_id, "toolName": name, "args": args})

        return calls

    @staticmethod
    def _parse_tool_args(raw_args: Any) -> dict[str, Any]:
        """Coerce a tool call's JSON `arguments` into a {str: str} args dict.

        Unparsable/non-dict → {} (the tool runs argless and can report/retry) rather than
        dropping the call.
        """
        if isinstance(raw_args, dict):
            return {k: v if isinstance(v, str) else json.dumps(v) for k, v in raw_args.items()}
        if isinstance(raw_args, str) and raw_args.strip():
            try:
                parsed = json.loads(raw_args)
            except (json.JSONDecodeError, ValueError):
                return {}
            if isinstance(parsed, dict):
                return {k: v if isinstance(v, str) else json.dumps(v) for k, v in parsed.items()}
        return {}

    def _tool_calls_from_chunks(self, chunks: list[Any]) -> list[dict[str, Any]]:
        """Reassemble native tool calls directly from streamed delta.tool_calls fragments.

        Fallback for when stream_chunk_builder can't assemble the response (it raised). Each
        streamed tool-call delta carries an `index`; `id`/`name` arrive once and `arguments`
        arrive as concatenated fragments — accumulate per index, in first-seen order.
        """
        by_index: dict[int, dict[str, Any]] = {}
        order: list[int] = []
        for chunk in chunks:
            choices = getattr(chunk, "choices", None)
            if not choices:
                continue
            delta = getattr(choices[0], "delta", None)
            for tc in getattr(delta, "tool_calls", None) or []:
                idx = getattr(tc, "index", 0) or 0
                slot = by_index.get(idx)
                if slot is None:
                    slot = {"id": None, "name": None, "args": ""}
                    by_index[idx] = slot
                    order.append(idx)
                if getattr(tc, "id", None):
                    slot["id"] = tc.id
                fn = getattr(tc, "function", None)
                if fn is not None:
                    if getattr(fn, "name", None):
                        slot["name"] = fn.name
                    if getattr(fn, "arguments", None):
                        slot["args"] += fn.arguments

        calls: list[dict[str, Any]] = []
        for i in order:
            slot = by_index[i]
            if not slot["name"]:
                continue
            calls.append(
                {
                    "id": slot["id"] or f"call_{i}",
                    "toolName": slot["name"],
                    "args": self._parse_tool_args(slot["args"]),
                }
            )
        return calls

    def _extract_thinking(self, chunks: list[Any]) -> list[dict[str, Any]] | None:
        if not chunks or not self._supports_reasoning():
            return None
        try:
            resp = stream_chunk_builder(chunks)
            if resp.choices and hasattr(resp.choices[0].message, "thinking_blocks"):
                blocks: list[dict[str, Any]] = resp.choices[0].message.thinking_blocks
                return blocks
        except Exception:  # noqa: BLE001, S110  # nosec B110
            pass
        return None

    def _update_usage_stats(self, response: Any) -> None:
        try:
            if hasattr(response, "usage") and response.usage:
                input_tokens = getattr(response.usage, "prompt_tokens", 0) or 0
                output_tokens = getattr(response.usage, "completion_tokens", 0) or 0

                cached_tokens = 0
                if hasattr(response.usage, "prompt_tokens_details"):
                    prompt_details = response.usage.prompt_tokens_details
                    if hasattr(prompt_details, "cached_tokens"):
                        cached_tokens = prompt_details.cached_tokens or 0

                cost = self._extract_cost(response)
            else:
                input_tokens = 0
                output_tokens = 0
                cached_tokens = 0
                cost = 0.0

            self._total_stats.input_tokens += input_tokens
            self._total_stats.output_tokens += output_tokens
            self._total_stats.cached_tokens += cached_tokens
            self._total_stats.cost += cost

        except Exception:  # noqa: BLE001, S110  # nosec B110
            pass

    def _extract_cost(self, response: Any) -> float:
        if hasattr(response, "usage") and response.usage:
            direct_cost = getattr(response.usage, "cost", None)
            if direct_cost is not None:
                return float(direct_cost)
        cost = 0.0
        try:
            if hasattr(response, "_hidden_params"):
                response._hidden_params.pop("custom_llm_provider", None)
            cost = completion_cost(response, model=self.config.canonical_model) or 0.0
        except Exception:  # noqa: BLE001
            cost = 0.0
        # Fall back to operator-configured pricing when LiteLLM has no price for
        # the configured model id (the common case for proxy / custom models).
        if cost <= 0.0:
            cost = self._manual_cost(response)
        return cost

    @staticmethod
    def _manual_cost(response: Any) -> float:
        """Estimate cost from PENTHOUND_LLM_INPUT_COST / _OUTPUT_COST (USD per 1M tokens)."""
        try:
            input_per_m = float(Config.get("penthound_llm_input_cost") or 0.0)
            output_per_m = float(Config.get("penthound_llm_output_cost") or 0.0)
        except (TypeError, ValueError):
            return 0.0
        if input_per_m <= 0.0 and output_per_m <= 0.0:
            return 0.0
        usage = getattr(response, "usage", None)
        if not usage:
            return 0.0
        input_tokens = getattr(usage, "prompt_tokens", 0) or 0
        output_tokens = getattr(usage, "completion_tokens", 0) or 0
        return (input_tokens * input_per_m + output_tokens * output_per_m) / 1_000_000

    def _should_retry(self, e: Exception) -> bool:
        code = getattr(e, "status_code", None) or getattr(
            getattr(e, "response", None), "status_code", None
        )
        return code is None or litellm._should_retry(code)

    def _raise_error(self, e: Exception) -> None:
        from penthound.telemetry import posthog

        posthog.error("llm_error", type(e).__name__)
        raise LLMRequestFailedError(f"LLM request failed: {type(e).__name__}", str(e)) from e

    def _is_anthropic(self) -> bool:
        if not self.config.model_name:
            return False
        return any(p in self.config.model_name.lower() for p in ["anthropic/", "claude"])

    def _supports_vision(self) -> bool:
        try:
            return bool(supports_vision(model=self.config.canonical_model))
        except Exception:  # noqa: BLE001
            return False

    def _supports_reasoning(self) -> bool:
        try:
            return bool(supports_reasoning(model=self.config.canonical_model))
        except Exception:  # noqa: BLE001
            return False

    def _supports_function_calling(self) -> bool:
        try:
            return bool(supports_function_calling(model=self.config.canonical_model))
        except Exception:  # noqa: BLE001
            return False

    def _resolve_native_tool_calling(self) -> bool:
        """Effective native-tool-calling mode for this model.

        Explicit override (PENTHOUND_NATIVE_TOOL_CALLING true/false) wins; otherwise auto-detect
        from the model's function-calling capability. Models that support it (Grok, Claude,
        GPT, GLM) get native; models that don't (e.g. Gemini 3 today) stay on the text
        protocol — no manual flag needed for the common case.
        """
        override = getattr(self.config, "native_tool_calling_override", None)
        if override is not None:
            return override
        return self._supports_function_calling()

    def _strip_images(self, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        result = []
        for msg in messages:
            content = msg.get("content")
            if isinstance(content, list):
                text_parts = []
                for item in content:
                    if isinstance(item, dict) and item.get("type") == "text":
                        text_parts.append(item.get("text", ""))
                    elif isinstance(item, dict) and item.get("type") == "image_url":
                        text_parts.append("[Image removed - model doesn't support vision]")
                result.append({**msg, "content": "\n".join(text_parts)})
            else:
                result.append(msg)
        return result

    def _add_cache_control(self, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not messages or not supports_prompt_caching(self.config.canonical_model):
            return messages

        result = list(messages)

        if result[0].get("role") == "system":
            content = result[0]["content"]
            result[0] = {
                **result[0],
                "content": [
                    {"type": "text", "text": content, "cache_control": {"type": "ephemeral"}}
                ]
                if isinstance(content, str)
                else content,
            }
        return result
