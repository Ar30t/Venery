"""Native tool-calling request/response path (P1).

With the flag on, the request carries tools=/tool_choice and the stream builds
tool_invocations from message.tool_calls. With it off, neither happens (text protocol).
No live API — the litellm layer is stubbed.
"""

from types import SimpleNamespace

import pytest

import penthound.tools  # noqa: F401 — register tools so schemas exist
from penthound.llm.config import LLMConfig
from penthound.llm.llm import LLM


@pytest.fixture(autouse=True)
def _model_env(monkeypatch):
    monkeypatch.setenv("PENTHOUND_LLM", "xai/grok-4.7")
    monkeypatch.setenv("LLM_API_KEY", "test-key")


def _make_llm(native: bool, monkeypatch):
    monkeypatch.setenv("PENTHOUND_NATIVE_TOOL_CALLING", "true" if native else "false")
    llm = LLM(LLMConfig(interactive=True), agent_name=None)
    # Neutralize capability probes so args are deterministic across environments.
    monkeypatch.setattr(llm, "_supports_vision", lambda: True)
    monkeypatch.setattr(llm, "_supports_reasoning", lambda: False)
    return llm


def test_build_args_includes_tools_when_native(monkeypatch):
    llm = _make_llm(True, monkeypatch)
    args = llm._build_completion_args([{"role": "user", "content": "hi"}])
    assert args.get("tools"), "native mode must pass tool schemas"
    assert args["tool_choice"] == "auto"
    names = {t["function"]["name"] for t in args["tools"]}
    assert "terminal_execute" in names


def test_build_args_omits_tools_when_text_protocol(monkeypatch):
    llm = _make_llm(False, monkeypatch)
    args = llm._build_completion_args([{"role": "user", "content": "hi"}])
    assert "tools" not in args
    assert "tool_choice" not in args


def _tool_call(name, arguments, call_id="call_1"):
    return SimpleNamespace(
        id=call_id,
        function=SimpleNamespace(name=name, arguments=arguments),
    )


def test_extract_native_tool_calls_parses_json_arguments(monkeypatch):
    llm = _make_llm(True, monkeypatch)
    built = SimpleNamespace(
        choices=[
            SimpleNamespace(
                message=SimpleNamespace(
                    tool_calls=[
                        _tool_call(
                            "terminal_execute",
                            '{"command": "id", "timeout": 10}',
                            "call-abc",
                        )
                    ]
                )
            )
        ]
    )
    calls = llm._extract_native_tool_calls(built)
    assert calls == [
        {
            "id": "call-abc",
            "toolName": "terminal_execute",
            "args": {"command": "id", "timeout": "10"},
        }
    ]


def test_extract_native_tool_calls_bad_json_yields_empty_args(monkeypatch):
    llm = _make_llm(True, monkeypatch)
    built = SimpleNamespace(
        choices=[
            SimpleNamespace(message=SimpleNamespace(tool_calls=[_tool_call("think", "not json")]))
        ]
    )
    calls = llm._extract_native_tool_calls(built)
    assert calls == [{"id": "call_1", "toolName": "think", "args": {}}]


def test_extract_native_tool_calls_none_when_no_calls(monkeypatch):
    llm = _make_llm(True, monkeypatch)
    built = SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(tool_calls=None))])
    assert llm._extract_native_tool_calls(built) == []
    assert llm._extract_native_tool_calls(None) == []


@pytest.mark.asyncio
async def test_stream_builds_invocations_from_native_tool_calls(monkeypatch):
    """End-to-end _stream in native mode: a stubbed litellm stream whose assembled message
    carries tool_calls must yield tool_invocations (not park on text)."""
    llm = _make_llm(True, monkeypatch)

    content_chunk = SimpleNamespace(
        choices=[SimpleNamespace(delta=SimpleNamespace(content="I'll start recon."))],
        usage=None,
    )
    usage_chunk = SimpleNamespace(
        choices=[SimpleNamespace(delta=SimpleNamespace(content=""))],
        usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5),
    )

    class _Stream:
        def __init__(self):
            self._items = [content_chunk, usage_chunk]

        def __aiter__(self):
            return self

        async def __anext__(self):
            if not self._items:
                raise StopAsyncIteration
            return self._items.pop(0)

    async def _fake_acompletion(**_kwargs):
        return _Stream()

    built = SimpleNamespace(
        choices=[
            SimpleNamespace(
                message=SimpleNamespace(
                    tool_calls=[_tool_call("terminal_execute", '{"command": "whoami"}', "call-x")]
                )
            )
        ],
        usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5),
    )

    monkeypatch.setattr("penthound.llm.llm.acompletion", _fake_acompletion)
    monkeypatch.setattr("penthound.llm.llm.stream_chunk_builder", lambda _chunks: built)
    monkeypatch.setattr(llm, "_update_usage_stats", lambda _b: None)
    monkeypatch.setattr(llm, "_extract_thinking", lambda _c: None)

    final = None
    async for r in llm._stream([{"role": "user", "content": "go"}]):
        final = r

    assert final.tool_invocations == [
        {"toolName": "terminal_execute", "args": {"command": "whoami"}}
    ]
    assert final.tool_calls_raw == [
        {"id": "call-x", "toolName": "terminal_execute", "args": {"command": "whoami"}}
    ]


def _tc_delta(index, *, id=None, name=None, arguments=None):
    fn = SimpleNamespace(name=name, arguments=arguments)
    return SimpleNamespace(index=index, id=id, function=fn)


def test_tool_calls_from_chunks_reassembles_fragments(monkeypatch):
    """Fallback: tool calls rebuilt from streamed delta.tool_calls fragments (id/name once,
    arguments concatenated across chunks)."""
    llm = _make_llm(True, monkeypatch)
    chunks = [
        SimpleNamespace(
            choices=[
                SimpleNamespace(
                    delta=SimpleNamespace(
                        content="",
                        tool_calls=[
                            _tc_delta(0, id="call-1", name="terminal_execute", arguments='{"comm')
                        ],
                    )
                )
            ]
        ),
        SimpleNamespace(
            choices=[
                SimpleNamespace(
                    delta=SimpleNamespace(
                        content="", tool_calls=[_tc_delta(0, arguments='and": "id"}')]
                    )
                )
            ]
        ),
    ]
    calls = llm._tool_calls_from_chunks(chunks)
    assert calls == [{"id": "call-1", "toolName": "terminal_execute", "args": {"command": "id"}}]


@pytest.mark.asyncio
async def test_stream_survives_chunk_builder_failure(monkeypatch):
    """If stream_chunk_builder raises (litellm 'Error building chunks...'), the turn must NOT
    fail — usage stats are skipped and tool calls are recovered from the raw chunk deltas."""
    llm = _make_llm(True, monkeypatch)

    tc_chunk = SimpleNamespace(
        choices=[
            SimpleNamespace(
                delta=SimpleNamespace(
                    content="I'll run it.",
                    tool_calls=[
                        _tc_delta(
                            0,
                            id="call-z",
                            name="terminal_execute",
                            arguments='{"command": "whoami"}',
                        )
                    ],
                )
            )
        ],
        usage=None,
    )

    class _Stream:
        def __init__(self):
            self._items = [tc_chunk]

        def __aiter__(self):
            return self

        async def __anext__(self):
            if not self._items:
                raise StopAsyncIteration
            return self._items.pop(0)

    async def _fake_acompletion(**_k):
        return _Stream()

    def _boom(_chunks):
        raise Exception("Error building chunks for logging/streaming usage calculation")

    monkeypatch.setattr("penthound.llm.llm.acompletion", _fake_acompletion)
    monkeypatch.setattr("penthound.llm.llm.stream_chunk_builder", _boom)
    monkeypatch.setattr(llm, "_extract_thinking", lambda _c: None)

    final = None
    async for r in llm._stream([{"role": "user", "content": "go"}]):
        final = r

    # turn did not raise; tool call recovered from raw deltas despite builder failure
    assert final.tool_invocations == [
        {"toolName": "terminal_execute", "args": {"command": "whoami"}}
    ]
    assert final.tool_calls_raw[0]["id"] == "call-z"
