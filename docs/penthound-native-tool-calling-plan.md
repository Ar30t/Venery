# Penthound: migrate text-protocol tool calls → litellm native tool calling

**Status:** P0–P3 IMPLEMENTED (flag-gated, default off), live-verified with Grok 4.7.
Remaining: run a full scan through the web server end-to-end; proxy-forwarding matrix for
`penthound/`-proxied models before flipping default on anywhere.
**Trigger:** xAI/Grok 4.7 stalls at `waiting_for_input` — it does NOT emit text-protocol
tool calls, only native `tools=` calls (proven directly). Strix supports Grok precisely
because it already did this migration (its old `parse_tool_invocations` text protocol was
replaced by the OpenAI Agents / Responses native path).

## Root cause (confirmed)

penthound does **text-protocol** tool calling: the model is told to emit
`<function=NAME><parameter=K>V</parameter></function>` as text; `parse_tool_invocations()`
regex-extracts it. Grok 4.7 via litellm `xai/` ignores those instructions and only
narrates. The SAME messages + `tools=[...]` → Grok instantly returns structured
`message.tool_calls`. Text-protocol-compatible models (Claude/GPT/GLM/Gemini/DeepSeek/Kimi)
comply; Grok does not. Native calling also removes the whole per-dialect-regex bug class.

## Design principles

1. **Capability auto-detect, fallback-preserving.** Native mode is decided per model from
   litellm's `supports_function_calling(model)`: models that support it (Grok, Claude, GPT,
   GLM) get native; models that don't (e.g. Gemini 3 today) stay on the text protocol — no
   manual flag for the common case. `PENTHOUND_NATIVE_TOOL_CALLING` is a tri-state OVERRIDE
   (unset → auto; true → force on; false → force off) for a broken proxy or an untrusted
   auto-decision. The text-protocol layer (`utils.py`) stays as the fallback path.
2. **One schema source of truth.** Generate JSON function schemas from the existing
   `_schema.xml` files (13 files / 36 tools) — no tool signatures change.
3. **Message-shape parity.** Native mode stores assistant `tool_calls` + one `role:"tool"`
   message per call (with `tool_call_id`); text mode keeps the current
   assistant-text + user-`"Tool Results:"` shape.

## Touchpoint map (verified file:line)

- Producer: `penthound/llm/llm.py::_stream` (199-260), `_build_completion_args` (297-324),
  `_get_chunk_content` (326-329), `LLMResponse` (59-63).
- Consumer: `penthound/agents/base_agent.py::_process_iteration` (467-535), `_execute_actions`
  (537-570); text-only park at 255-256; malformed-retry safety net at 514-532.
- Result feedback: `penthound/tools/executor.py::_format_tool_result` (258-287),
  `_execute_single_tool` (290-328), `process_tool_invocations` (344-373) — currently one
  aggregated `role:"user"` "Tool Results:" message.
- Message store: `penthound/agents/state.py::add_message` (51-58) — no `tool_calls`/`tool` role.
- Schema source: `penthound/tools/registry.py` (`_parse_param_schema` 90-115, `register_tool`
  190-250, `get_tools_prompt` 280-300) + 13 `*_schema.xml`.
- Prompt: `penthound/agents/PenthoundAgent/system_prompt.jinja` `<tool_usage>` (364-435),
  catalog at 434 via `get_tools_prompt()`.
- Compression: `penthound/llm/memory_compressor.py` (`_extract_message_text` 69-84,
  `get_message_tokens` 56-66, `compress_history` 187-247).
- Arg coercion (redundant under native): `penthound/tools/argument_parser.py`.
- Interrupted-tool marker heuristic assumes "Tool Results:" user msg:
  `base_agent.py::_inject_interrupted_tool_observation` (441-465).

## Phases

### P0 — JSON schema generation + flag (no behavior change)
- Add `penthound/tools/schema_json.py`: `tool_json_schemas() -> list[dict]` converting each
  registered tool's `xml_schema` → `{type:"function", function:{name, description,
  parameters:{type:"object", properties, required}}}`. Type map:
  string→string, integer→integer, number→number, boolean→boolean, list→array, dict→object;
  unknown→string. Reuse the XML already parsed by `_parse_param_schema`; extend it to also
  capture `type` + per-param `description`.
- Add `PENTHOUND_NATIVE_TOOL_CALLING` to `Config` (tracked var) + `LLMConfig`.
- Unit tests: every registered tool yields a valid schema; types map correctly; required
  set matches the XML. **No production path changed yet.**

### P1 — request + response path (behind flag)
- `_build_completion_args`: when native, add `tools=tool_json_schemas()` and
  `tool_choice="auto"`.
- `_stream`: when native, accumulate `delta.tool_calls` (id/name/arguments fragments) via
  `stream_chunk_builder`, and populate `LLMResponse.tool_invocations` from
  `message.tool_calls` (parse `arguments` JSON → args dict; keep `tool_call_id` + raw name).
  Skip the text-tag early-cut and `parse_tool_invocations` in native mode. Text mode
  unchanged.
- `LLMResponse`: add optional `tool_calls_raw` (id+name+args) so the consumer can build the
  paired messages.
- `base_agent._process_iteration`: consume native invocations the same way; the malformed
  text-retry branch only applies in text mode.

### P2 — message shape + result feedback (behind flag)
- `state.add_message`: allow an optional `tool_calls` field on assistant messages and a new
  `role:"tool"` message with `tool_call_id`.
- `executor.process_tool_invocations`: in native mode, append one `role:"tool"` message per
  invocation `{role:"tool", tool_call_id, content}` (images become an adjacent user part if
  present, since the tool role can't carry image parts on all providers). Text mode keeps
  the aggregated "Tool Results:" user message.
- `_inject_interrupted_tool_observation`: native-aware detection (assistant msg has
  `tool_calls` but no following `tool` message = interrupted).

### P3 — compression pairing + prompt + cleanup
- `memory_compressor`: count/serialize `tool_calls`; **never** split an assistant-tool-call
  message from its `role:"tool"` results across a summary boundary (pair-aware chunking) —
  native APIs reject orphaned `tool_call_id`.
- `system_prompt.jinja`: in native mode, drop the `<tool_usage>` XML-format spec and the
  `get_tools_prompt()` catalog (the model gets tools via `tools=`); keep tool-selection
  guidance. Gate via a jinja flag.
- Verify with a live Grok scan end-to-end; then consider flipping the default on per
  deployment. Keep `utils.py` text parser as fallback. Remove dead `format_tool_call`.

## Test matrix
- P0: schema-generation unit tests (all 36 tools).
- Regression: existing `tests/llm/test_tool_parsing.py`, `test_malformed_tool_call_retry.py`,
  `test_scan_resume.py`, `test_reasoning_effort.py` must stay green with flag OFF.
- Native: new tests asserting `_build_completion_args` includes `tools=` when on; `_stream`
  yields `tool_invocations` from a mocked `tool_calls` stream; `role:"tool"` feedback shape;
  compressor keeps call/result pairs together.
- Live: Grok 4.7 scan reaches tool execution (not `waiting_for_input`).

## Proxy note
Grok here is DIRECT `xai/grok-4.7` (litellm native provider), so native `tools=` reaches
api.x.ai unmodified. For `penthound/`-proxied models, P3 must verify the proxy forwards
`tools`/`tool_choice` and returns `tool_calls`; if any backing model doesn't, leave the flag
off for that deployment (text fallback).
