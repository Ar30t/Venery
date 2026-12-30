"""Tool-call text-protocol parsing, incl. the GLM <tool_call> dialect.

penthound does text-protocol tool calling: the LLM emits tool calls as text and
parse_tool_invocations() extracts them. GLM-family models wrap the call in
<tool_call>…</tool_call> and open with a bracket-less `function=NAME`, which the
canonical <function=NAME>…</function> parser did not recognize — the call was
dropped and (in interactive scans) the agent parked on a "text-only" turn.
"""

from penthound.llm.utils import (
    clean_content,
    looks_like_tool_call_attempt,
    normalize_tool_format,
    parse_tool_invocations,
)


# The exact shape observed in a live GLM-5.2 scan (closes with </function>).
GLM_REAL = (
    "<tool_call>function=str_replace_editor "
    "<parameter=command>view</parameter> "
    "<parameter=path>/workspace/app/api/conversation.controller.ts</parameter> "
    "</function>"
)


def test_glm_tool_call_dialect_parses():
    calls = parse_tool_invocations(GLM_REAL)
    assert calls is not None, "GLM <tool_call> dialect must parse into an invocation"
    assert len(calls) == 1
    assert calls[0]["toolName"] == "str_replace_editor"
    assert calls[0]["args"]["command"] == "view"
    assert calls[0]["args"]["path"] == "/workspace/app/api/conversation.controller.ts"


def test_function_name_attribute_form_parses():
    """Some models emit <function name="NAME"> (attribute form) instead of the
    canonical <function=NAME>. The exact shape observed in a live scan that hung:
    the agent parked on a text-only turn because the call did not parse."""
    content = (
        '<function name="terminal_execute">'
        "<parameter=command>echo alive</parameter>"
        "<parameter=timeout>10</parameter>"
        "</function>"
    )
    calls = parse_tool_invocations(content)
    assert calls is not None, "<function name=…> must parse, not park on a text-only turn"
    assert len(calls) == 1
    assert calls[0]["toolName"] == "terminal_execute"
    assert calls[0]["args"] == {"command": "echo alive", "timeout": "10"}


def test_function_and_parameter_unquoted_attribute_form_parses():
    """The attribute form with UNQUOTED values — <function name=NAME> and
    <parameter name=NAME> — must parse. Observed live: a grep call parked the agent."""
    content = (
        "<function name=terminal_execute>"
        '<parameter name=command>grep -n "buildApp" /workspace/api/server.ts</parameter>'
        "</function>"
    )
    calls = parse_tool_invocations(content)
    assert calls is not None
    assert calls[0]["toolName"] == "terminal_execute"
    assert calls[0]["args"]["command"] == 'grep -n "buildApp" /workspace/api/server.ts'


def test_function_name_attribute_single_quote_and_attr_params():
    content = (
        "<function name='terminal_execute'>"
        '<parameter name="command">id</parameter>'
        "</function>"
    )
    calls = parse_tool_invocations(content)
    assert calls is not None
    assert calls[0]["toolName"] == "terminal_execute"
    assert calls[0]["args"]["command"] == "id"


def test_kimi_delimiter_format_parses():
    """Kimi/Moonshot (K2/K3) emit tool calls as <|open|>…<|sep|> delimiter tokens with
    no closing tags. Observed live: a `think` call parked the agent."""
    raw = (
        "<|open|>tools<|sep|>"
        '<|open|>call tool="think" index="1"<|sep|>'
        '<|open|>argument key="thought" type="string"<|sep|>'
        "This is a rerun validation scan. Plan: read prior findings in /workspace/."
    )
    calls = parse_tool_invocations(raw)
    assert calls is not None
    assert calls[0]["toolName"] == "think"
    assert calls[0]["args"]["thought"].startswith("This is a rerun validation scan.")


def test_kimi_delimiter_format_multi_arg_with_close():
    raw = (
        '<|open|>call tool="terminal_execute" index="1"<|sep|>'
        '<|open|>argument key="command" type="string"<|sep|>grep -n "buildApp" /app/server.ts'
        '<|open|>argument key="timeout" type="number"<|sep|>15<|close|>'
    )
    calls = parse_tool_invocations(raw)
    assert calls is not None
    assert calls[0]["toolName"] == "terminal_execute"
    assert calls[0]["args"] == {"command": 'grep -n "buildApp" /app/server.ts', "timeout": "15"}


def test_kimi_delimiter_token_marks_attempt_for_safety_net():
    assert looks_like_tool_call_attempt('<|open|>call tool="think" index="1"<|sep|>') is True


def test_xai_grok_function_call_named_params_parses():
    """xAI/Grok emit <xai:function_call name="X"> … </xai:function_call>. With named
    <parameter> tags in the body it must parse into a real invocation, not park the
    agent on a text-only 'waiting for input' turn."""
    content = (
        '<xai:function_call name="terminal_execute">'
        '<parameter name="command">id</parameter>'
        '<parameter name="timeout">10</parameter>'
        "</xai:function_call>"
    )
    calls = parse_tool_invocations(content)
    assert calls is not None, "<xai:function_call> must parse, not park on a text-only turn"
    assert len(calls) == 1
    assert calls[0]["toolName"] == "terminal_execute"
    assert calls[0]["args"] == {"command": "id", "timeout": "10"}


def test_xai_grok_function_call_json_body_parses():
    """Grok often emits its arguments as a JSON object inside the call body; the
    JSON-body fallback must recover the args once the wrapper is normalized."""
    content = (
        '<xai:function_call name="terminal_execute">'
        '{"command": "whoami", "timeout": 15}'
        "</xai:function_call>"
    )
    calls = parse_tool_invocations(content)
    assert calls is not None
    assert calls[0]["toolName"] == "terminal_execute"
    assert calls[0]["args"] == {"command": "whoami", "timeout": "15"}


def test_xai_grok_function_call_normalizes_to_canonical():
    content = (
        '<xai:function_call name="finish_scan">'
        '<parameter name="summary">done</parameter>'
        "</xai:function_call>"
    )
    normalized = normalize_tool_format(content)
    assert "xai:function_call" not in normalized
    assert normalized.startswith("<function=finish_scan>")
    assert normalized.rstrip().endswith("</function>")


def test_xai_grok_positional_body_marks_attempt_for_safety_net():
    """Grok's raw stall shape (Zed #41201): the tool name is in name=, but the args are
    space/newline-separated positional VALUES with no <parameter> tags — unmappable to
    names without the schema. It must at least register as a tool-call ATTEMPT so the
    corrective-retry safety net fires instead of the agent parking forever."""
    raw = (
        '<xai:function_call name="edit_file">\n'
        "Update the SerbianCompanyInfo class to include kyc_form_metadata\n"
        "src/search/company/output_models.py\n"
        "edit\n"
        "</xai:function_call>"
    )
    assert looks_like_tool_call_attempt(raw) is True


def test_xai_function_call_marker_is_attempt():
    assert looks_like_tool_call_attempt('<xai:function_call name="think">') is True


def test_looks_like_attempt_on_unparseable_malformed_call():
    """A sentence where the function name belongs can't parse — but it IS a tool-call
    attempt, so the agent should retry (not park). Real stuck case."""
    raw = (
        "<function name=i want to see the base_tool logic and web_auth api>"
        "<parameter=http_method>GET</parameter>"
        "<parameter=url>https://x/mcp</parameter></function>"
    )
    assert parse_tool_invocations(raw) is None
    assert looks_like_tool_call_attempt(raw) is True


def test_looks_like_attempt_markers():
    assert looks_like_tool_call_attempt("<function=terminal_execute>")
    assert looks_like_tool_call_attempt("some text </function> more")
    assert looks_like_tool_call_attempt("<parameter=command>x</parameter>")
    assert looks_like_tool_call_attempt('<invoke name="x">')
    assert looks_like_tool_call_attempt("<tool_call>x")


def test_looks_like_attempt_ignores_plain_prose():
    assert looks_like_tool_call_attempt("I'll call the function to read the file.") is False
    assert looks_like_tool_call_attempt("the function buildApp in server.ts") is False
    assert looks_like_tool_call_attempt("") is False


def test_bare_function_tag_paramless_parses():
    """The bare-tag form <function>NAME</function> (name as the tag's text, no `=`
    and no attribute) must parse instead of parking the agent on a text-only turn.
    Paramless is still a valid invocation — the tool runs and can report/retry."""
    calls = parse_tool_invocations("<function>str_replace_editor</function>")
    assert calls is not None
    assert calls[0]["toolName"] == "str_replace_editor"
    assert calls[0]["args"] == {}


def test_bare_function_tag_with_params_parses():
    content = (
        "<function>terminal_execute"
        "<parameter=command>echo alive</parameter>"
        "<parameter=timeout>10</parameter>"
        "</function>"
    )
    calls = parse_tool_invocations(content)
    assert calls is not None
    assert calls[0]["toolName"] == "terminal_execute"
    assert calls[0]["args"] == {"command": "echo alive", "timeout": "10"}


def test_bare_function_tag_in_prose_is_not_a_call():
    """Prose that merely mentions the <function> tag must NOT be mistaken for a call."""
    assert parse_tool_invocations("wrap a call in the <function> tag when needed") is None


def test_unclosed_parameter_value_is_captured_not_dropped():
    """A <parameter> whose value never gets a </parameter> (common with long
    multi-line think `thought` values) must still be captured — otherwise the tool
    is invoked with empty args and the agent can loop retrying an empty call."""
    thought = "Resume live testing. AdminAuthMiddleware compares SHA-256 via timingSafeEqual."
    # function closed, parameter left open
    calls = parse_tool_invocations(f"<function=think>\n<parameter=thought>{thought}\n</function>")
    assert calls is not None
    assert calls[0]["toolName"] == "think"
    assert calls[0]["args"]["thought"].strip() == thought

    # neither the parameter nor the function closed (autoclosed by fix_incomplete)
    calls2 = parse_tool_invocations(f"<function=think><parameter=thought>{thought}")
    assert calls2 is not None
    assert calls2[0]["args"]["thought"].strip() == thought


def test_unclosed_first_parameter_still_splits_on_next_parameter():
    """An unclosed <parameter> must not swallow the following parameter."""
    content = (
        "<function=str_replace_editor>"
        "<parameter=command>view<parameter=path>/x.ts</parameter></function>"
    )
    calls = parse_tool_invocations(content)
    assert calls is not None
    assert calls[0]["args"] == {"command": "view", "path": "/x.ts"}


def test_glm_tool_call_closed_with_tool_call_tag():
    content = (
        "<tool_call>function=finish_scan "
        "<parameter=summary>done</parameter>"
        "</tool_call>"
    )
    calls = parse_tool_invocations(content)
    assert calls is not None
    assert calls[0]["toolName"] == "finish_scan"
    assert calls[0]["args"]["summary"] == "done"


def test_glm_tool_call_inner_bracket_variant():
    # <tool_call><function=X> … </function> should normalize the same way.
    content = "<tool_call><function=list_notes><parameter=category>wiki</parameter></function>"
    calls = parse_tool_invocations(content)
    assert calls is not None
    assert calls[0]["toolName"] == "list_notes"
    assert calls[0]["args"]["category"] == "wiki"


def test_glm_normalization_produces_canonical_form():
    normalized = normalize_tool_format(GLM_REAL)
    assert "<tool_call>" not in normalized
    assert "</tool_call>" not in normalized
    assert normalized.startswith("<function=str_replace_editor>")
    assert normalized.rstrip().endswith("</function>")


def test_clean_content_strips_glm_tool_call():
    content = f"Let me inspect the controller.\n{GLM_REAL}"
    cleaned = clean_content(content)
    assert "tool_call" not in cleaned
    assert "str_replace_editor" not in cleaned
    assert "Let me inspect the controller." in cleaned


def test_glm_bare_tool_name_opener():
    # The most common GLM form: <tool_call>NAME <parameter=…> with no `function=`.
    content = (
        "<tool_call>terminal_execute "
        "<parameter=command>cat /workspace/app/index.ts</parameter>"
        "</function>"
    )
    calls = parse_tool_invocations(content)
    assert calls is not None
    assert calls[0]["toolName"] == "terminal_execute"
    assert calls[0]["args"]["command"] == "cat /workspace/app/index.ts"


def test_glm_arg_key_value_parameter_form():
    content = (
        "<tool_call>str_replace_editor"
        "<arg_key>command</arg_key><arg_value>view</arg_value>"
        "<arg_key>path</arg_key><arg_value>/workspace/app/x.ts</arg_value>"
        "</tool_call>"
    )
    calls = parse_tool_invocations(content)
    assert calls is not None
    assert calls[0]["toolName"] == "str_replace_editor"
    assert calls[0]["args"]["command"] == "view"
    assert calls[0]["args"]["path"] == "/workspace/app/x.ts"


def test_glm_narration_then_tool_call_same_message():
    content = (
        "Let me read the key source files.\n"
        "<tool_call>str_replace_editor "
        "<parameter=command>view</parameter>"
        "<parameter=path>/workspace/app/pkg.json</parameter>"
        "</function>"
    )
    calls = parse_tool_invocations(content)
    assert calls is not None
    assert calls[0]["toolName"] == "str_replace_editor"


# --- regression guards: existing dialects must keep working -------------------


def test_canonical_function_format_still_parses():
    content = "<function=run_command><parameter=command>ls -la</parameter></function>"
    calls = parse_tool_invocations(content)
    assert calls is not None
    assert calls[0]["toolName"] == "run_command"
    assert calls[0]["args"]["command"] == "ls -la"


def test_invoke_name_format_still_parses():
    content = (
        '<function_calls><invoke name="run_command">'
        '<parameter name="command">whoami</parameter>'
        "</invoke></function_calls>"
    )
    calls = parse_tool_invocations(content)
    assert calls is not None
    assert calls[0]["toolName"] == "run_command"
    assert calls[0]["args"]["command"] == "whoami"


def test_plain_text_without_tool_call_is_none():
    assert parse_tool_invocations("Good — auth is properly protected. Let me continue.") is None


def test_stray_tool_call_tag_in_prose_is_not_a_call():
    # A <tool_call> mentioned in prose (name followed by a word, not a param/arg tag)
    # must NOT be extracted as a call — even if a stray </function> appears elsewhere,
    # and even relying on the incomplete-tag autoclose.
    stray = "I'll use <tool_call> to invoke the system. </function> Done."
    assert parse_tool_invocations(stray) is None
    assert parse_tool_invocations("The <tool_call> syntax wraps a function call.") is None
    assert parse_tool_invocations("See <tool_call> for details on the format.") is None


def test_prose_then_real_glm_tool_call_extracts_only_the_call():
    content = (
        "The <tool_call> syntax is how I call tools. Now I'll actually run one:\n"
        "<tool_call>terminal_execute <parameter=command>whoami</parameter></function>"
    )
    calls = parse_tool_invocations(content)
    assert calls is not None
    assert len(calls) == 1
    assert calls[0]["toolName"] == "terminal_execute"
    assert calls[0]["args"]["command"] == "whoami"
