import logging
import time
from typing import Any

import litellm

from penthound.config.config import Config, resolve_llm_config


logger = logging.getLogger(__name__)


MAX_TOTAL_TOKENS = 100_000
MIN_RECENT_MESSAGES = 15
_EXCERPT_HEAD_CHARS = 1000
_EXCERPT_TAIL_CHARS = 500

SUMMARY_PROMPT_TEMPLATE = """You are an agent performing context
condensation for a security agent. Your job is to compress scan data while preserving
ALL operationally critical information for continuing the security assessment.

CRITICAL ELEMENTS TO PRESERVE:
- Discovered vulnerabilities and potential attack vectors
- Scan results and tool outputs (compressed but maintaining key findings)
- Access credentials, tokens, or authentication details found
- System architecture insights and potential weak points
- Progress made in the assessment
- Failed attempts and dead ends (to avoid duplication)
- Any decisions made about the testing approach

COMPRESSION GUIDELINES:
- Preserve exact technical details (URLs, paths, parameters, payloads)
- Summarize verbose tool outputs while keeping critical findings
- Maintain version numbers, specific technologies identified
- Keep exact error messages that might indicate vulnerabilities
- Compress repetitive or similar findings into consolidated form

Remember: Another security agent will use this summary to continue the assessment.
They must be able to pick up exactly where you left off without losing any
operational advantage or context needed to find vulnerabilities.

CONVERSATION SEGMENT TO SUMMARIZE:
{conversation}

Provide a technically precise summary that preserves all operational security context while
keeping the summary concise and to the point."""


def _count_tokens(text: str, model: str) -> int:
    try:
        count = litellm.token_counter(model=model, text=text)
        return int(count)
    except Exception:
        logger.exception("Failed to count tokens")
        return len(text) // 4  # Rough estimate


def get_message_tokens(msg: dict[str, Any], model: str) -> int:
    content = msg.get("content", "")
    tokens = 0
    if isinstance(content, str):
        tokens = _count_tokens(content, model)
    elif isinstance(content, list):
        tokens = sum(
            _count_tokens(item.get("text", ""), model)
            for item in content
            if isinstance(item, dict) and item.get("type") == "text"
        )
    # Native tool calling: the call itself lives in tool_calls (name + JSON arguments), not
    # in content — count it so an assistant tool-call turn isn't seen as ~0 tokens.
    tool_calls = msg.get("tool_calls")
    if isinstance(tool_calls, list):
        for tc in tool_calls:
            fn = tc.get("function", {}) if isinstance(tc, dict) else {}
            tokens += _count_tokens(str(fn.get("name", "")) + str(fn.get("arguments", "")), model)
    return tokens


def _safe_split_index(regular_msgs: list[dict[str, Any]], min_recent: int) -> int:
    """Split point for recent-vs-old that never orphans a native tool-call group.

    Native tool calling stores an assistant message with ``tool_calls`` followed by one
    ``role:"tool"`` message per call (linked by ``tool_call_id``). If the recent/old
    boundary lands inside such a group — assistant on the old (summarized) side, or a
    ``tool`` result on the old side while its assistant call is kept — the provider rejects
    the request (orphaned tool_call_id). Move the boundary earlier so the whole group stays
    on the recent side. Returns an index into ``regular_msgs`` (0 = keep everything).
    """
    if len(regular_msgs) <= min_recent:
        return 0

    idx = len(regular_msgs) - min_recent
    # Walk the boundary earlier while it would cut a tool group. A ``role:"tool"`` message
    # at the boundary must keep its preceding assistant(tool_calls); an assistant(tool_calls)
    # just before the boundary must keep its following ``role:"tool"`` results (which are on
    # the recent side already, so only the leading-``tool`` case needs to pull back).
    while idx > 0 and regular_msgs[idx].get("role") == "tool":
        idx -= 1
    # If the message now just before the boundary is an assistant with tool_calls, its
    # results were the ``tool`` messages we just pulled onto the recent side — good. But if
    # the boundary itself is an assistant(tool_calls) (results already on recent side), that
    # is fine. Nothing more to do.
    return idx


def _chunk_messages(messages: list[dict[str, Any]], size: int) -> list[list[dict[str, Any]]]:
    """Split into chunks of about ``size``, keeping tool results with their call."""
    chunks = []
    start = 0
    while start < len(messages):
        end = start + size
        while end < len(messages) and messages[end].get("role") == "tool":
            end += 1
        chunks.append(messages[start:end])
        start = end
    return chunks


def _extract_message_text(msg: dict[str, Any]) -> str:
    content = msg.get("content") or ""
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict):
                if item.get("type") == "text":
                    parts.append(item.get("text", ""))
                elif item.get("type") == "image_url":
                    parts.append("[IMAGE]")
        text = " ".join(parts)
    else:
        text = str(content)

    # Native tool calling keeps the command outside `content`; without it a summary
    # would hold results with no record of what was run.
    lines = [text] if text else []
    for call in msg.get("tool_calls") or []:
        fn = call.get("function") or {}
        lines.append(f"[tool call] {fn.get('name', '')}({fn.get('arguments', '')})")
    return "\n".join(lines)


def _excerpt_messages(messages: list[dict[str, Any]]) -> dict[str, Any]:
    """Shorten every message instead of summarizing, for when the LLM call fails.

    Bounded, so a chunk that can never be summarized can't overflow the context.
    """
    excerpts = []
    for msg in messages:
        text = _extract_message_text(msg)
        cut = len(text) - _EXCERPT_HEAD_CHARS - _EXCERPT_TAIL_CHARS
        if cut > 0:
            text = (
                f"{text[:_EXCERPT_HEAD_CHARS]}\n[... {cut} characters cut ...]\n"
                f"{text[-_EXCERPT_TAIL_CHARS:]}"
            )
        excerpts.append(f"{msg.get('role', 'unknown')}: {text}")
    body = "\n".join(excerpts)
    return {
        "role": "user",
        "content": (
            f"<context_summary message_count='{len(messages)}'>"
            f"Summarizing failed; these are shortened originals.\n{body}</context_summary>"
        ),
    }


def _summarize_messages(
    messages: list[dict[str, Any]],
    model: str,
    timeout: int = 30,
) -> dict[str, Any]:
    if not messages:
        empty_summary = "<context_summary message_count='0'>{text}</context_summary>"
        return {
            "role": "user",
            "content": empty_summary.format(text="No messages to summarize"),
        }

    formatted = []
    for msg in messages:
        role = msg.get("role", "unknown")
        text = _extract_message_text(msg)
        formatted.append(f"{role}: {text}")

    conversation = "\n".join(formatted)
    prompt = SUMMARY_PROMPT_TEMPLATE.format(conversation=conversation)

    _, api_key, api_base = resolve_llm_config()

    max_retries = int(Config.get("penthound_llm_max_retries") or "5")
    completion_args: dict[str, Any] = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "timeout": timeout,
    }
    if api_key:
        completion_args["api_key"] = api_key
    if api_base:
        completion_args["api_base"] = api_base

    for attempt in range(max_retries + 1):
        try:
            response = litellm.completion(**completion_args)
            summary = response.choices[0].message.content or ""
            if not summary.strip():
                logger.warning("Summarizer returned nothing; keeping excerpts instead")
                break
            summary_msg = "<context_summary message_count='{count}'>{text}</context_summary>"
            return {
                "role": "user",
                "content": summary_msg.format(count=len(messages), text=summary),
            }
        except Exception as e:
            should_retry = attempt < max_retries and (
                isinstance(e, litellm.Timeout)
                or getattr(e, "status_code", None) is None
                or litellm._should_retry(getattr(e, "status_code", None))
            )
            if not should_retry:
                logger.exception("Failed to summarize messages; keeping excerpts instead")
                break
            wait = min(90, 2 * (2**attempt))
            logger.warning(
                "Summarize attempt %s failed (%s), retrying in %ss",
                attempt + 1,
                type(e).__name__,
                wait,
            )
            time.sleep(wait)

    return _excerpt_messages(messages)


def _handle_images(messages: list[dict[str, Any]], max_images: int) -> None:
    image_count = 0
    for msg in reversed(messages):
        content = msg.get("content", [])
        if isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and item.get("type") == "image_url":
                    if image_count >= max_images:
                        item.update(
                            {
                                "type": "text",
                                "text": "[Previously attached image removed to preserve context]",
                            }
                        )
                    else:
                        image_count += 1


class MemoryCompressor:
    def __init__(
        self,
        max_images: int = 3,
        model_name: str | None = None,
        timeout: int | None = None,
    ):
        self.max_images = max_images
        self.model_name = model_name or Config.get("penthound_llm")
        self.timeout = timeout or int(
            Config.get("penthound_memory_compressor_timeout") or Config.get("llm_timeout") or "300"
        )

        if not self.model_name:
            raise ValueError("PENTHOUND_LLM environment variable must be set and not empty")

    def compress_history(
        self,
        messages: list[dict[str, Any]],
        reserved_tokens: int = 0,
    ) -> list[dict[str, Any]]:
        """Compress conversation history to stay within token limits.

        Args:
            messages: Conversation history messages to compress.
            reserved_tokens: Tokens already reserved for system prompt and
                other framing messages outside the conversation history.
                Subtracted from the budget before checking limits.

        Strategy:
        1. Handle image limits first
        2. Keep all system messages
        3. Keep minimum recent messages
        4. Summarize older messages when total tokens exceed limit

        The compression preserves:
        - All system messages unchanged
        - Most recent messages intact
        - Critical security context in summaries
        - Recent images for visual context
        - Technical details and findings
        """
        if not messages:
            return messages

        _handle_images(messages, self.max_images)

        system_msgs = []
        regular_msgs = []
        for msg in messages:
            if msg.get("role") == "system":
                system_msgs.append(msg)
            else:
                regular_msgs.append(msg)

        split = _safe_split_index(regular_msgs, MIN_RECENT_MESSAGES)
        recent_msgs = regular_msgs[split:]
        old_msgs = regular_msgs[:split]

        # Type assertion since we ensure model_name is not None in __init__
        model_name: str = self.model_name  # type: ignore[assignment]

        total_tokens = reserved_tokens + sum(
            get_message_tokens(msg, model_name) for msg in system_msgs + regular_msgs
        )

        if total_tokens <= MAX_TOTAL_TOKENS * 0.9:
            return messages

        compressed = [
            _summarize_messages(chunk, model_name, self.timeout)
            for chunk in _chunk_messages(old_msgs, 10)
        ]

        return system_msgs + compressed + recent_msgs
