import html
import json
import re
from typing import Any


_INVOKE_OPEN = re.compile(r'<invoke\s+name=["\']([^"\']+)["\']>')
# Some models emit the attribute form <function name="NAME"> (space + name=) instead
# of the canonical <function=NAME> — quotes optional (name="NAME" / name='NAME' /
# name=NAME). The parser only matches <function=…>, so without this the whole call is
# dropped and the agent parks on a text-only turn.
_FUNCTION_NAME_ATTR = re.compile(r'<function\s+name=["\']?([^"\'>\s]+)["\']?\s*>')
# And the bare-tag form <function>NAME …</function> — the tool name is the tag's leading
# text, with no `=` and no name= attribute. NAME must be followed by a real boundary
# (a consumed ">" or a lookahead "<" for the next tag / the closing </function>) so
# prose that merely mentions "<function>" is not mistaken for a call.
_FUNCTION_BARE_OPEN = re.compile(r"<function>\s*([A-Za-z_][A-Za-z0-9_.]*)\s*(?:>|(?=<))")
_PARAM_NAME_ATTR = re.compile(r'<parameter\s+name=["\']?([^"\'>\s]+)["\']?\s*>')
_FUNCTION_CALLS_TAG = re.compile(r"</?function_calls>")
_MINIMAX_TOOL_CALL_TAG = re.compile(r"</?minimax:tool_call>")
_STRIP_TAG_QUOTES = re.compile(r"<(function|parameter)\s*=\s*([^>]*?)>")

# GLM-family models wrap tool calls in <tool_call>…</tool_call> using several
# dialects that the canonical <function=NAME>…</function> parser doesn't
# recognize, so the call is silently dropped and (in interactive scans) the agent
# parks on the "text-only" turn. Observed openers, all normalized to <function=NAME>:
#   <tool_call>function=NAME …     (bracket-less function=)
#   <tool_call><function=NAME> …   (canonical, just wrapped)
#   <tool_call>NAME …              (bare tool name — the most common GLM form)
# and the native GLM parameter form <arg_key>K</arg_key><arg_value>V</arg_value>,
# normalized to <parameter=K>V</parameter>. NAME must be immediately followed by a real
# call boundary — a consumed ">" (e.g. <tool_call><function=X>) or a lookahead "<" (the
# next <parameter=/<arg_key>/<function= tag) — so prose like "<tool_call> to invoke ..."
# (name followed by a word, not a tag) is NOT mistaken for a tool call.
_GLM_TOOL_CALL_OPEN = re.compile(
    r"<tool_call>\s*(?:<?\s*function\s*=\s*)?([A-Za-z_][A-Za-z0-9_.]*)\s*(?:>|(?=<))"
)
_GLM_ARG_PAIR = re.compile(
    r"<arg_key>\s*(.*?)\s*</arg_key>\s*<arg_value>\s*(.*?)\s*</arg_value>", re.DOTALL
)
_TOOL_CALL_TAG = re.compile(r"</?tool_call>")

# Kimi / Moonshot (K2/K3) delimiter-token tool-call format, e.g.:
#   <|open|>tools<|sep|>
#   <|open|>call tool="NAME" index="1"<|sep|>
#   <|open|>argument key="KEY" type="string"<|sep|>VALUE …
# The stream carries no closing tags, so map the openers to <function=NAME> /
# <parameter=KEY>, drop the "tools" section wrapper, and strip any stray <|…|> control
# tokens (<|close|>, <|im_end|>, …). The missing </parameter>/</function> are supplied
# downstream by the tolerant parameter parse + fix_incomplete_tool_call. [^|] keeps each
# match inside a single token (every Kimi delimiter contains "|").
_KIMI_SECTION_OPEN = re.compile(r"<\|open\|>\s*tools\s*<\|sep\|>")
_KIMI_CALL_OPEN = re.compile(r'<\|open\|>\s*call\s+tool="([^"]+)"[^|]*?<\|sep\|>')
_KIMI_ARG_OPEN = re.compile(r'<\|open\|>\s*argument\s+key="([^"]+)"[^|]*?<\|sep\|>')
_KIMI_STRAY_TOKEN = re.compile(r"<\|[^|]*\|>")

# xAI / Grok native tool-call format, e.g.:
#   <xai:function_call name="terminal_execute">
#   <parameter name="command">id</parameter>
#   </xai:function_call>
# The opener carries the tool name as a name= attribute (quotes optional) and closes
# with </xai:function_call>. Rewrite the opener to the canonical <function=NAME> and
# the close to </function>; parameters (Grok's own <parameter name=…> form, or a raw
# JSON argument body) are then picked up by the shared parameter/JSON-body parse below.
_XAI_CALL_OPEN = re.compile(r'<xai:function_call\s+name=["\']?([^"\'>\s]+)["\']?\s*>')
_XAI_CALL_CLOSE = re.compile(r"</xai:function_call>")


def normalize_tool_format(content: str) -> str:
    """Convert alternative tool-call XML formats to the expected one.

    Handles:
      <minimax:tool_call>...</minimax:tool_call>  → stripped
      <function_calls>...</function_calls>  → stripped
      <invoke name="X">                     → <function=X>
      <function name="X"> / name=X (unquoted) → <function=X>
      <function>X</function>                → <function=X></function>
      <parameter name="X"> / name=X (unquoted) → <parameter=X>
      </invoke>                             → </function>
      <function="X">                        → <function=X>
      <parameter="X">                       → <parameter=X>
      <|open|>call tool="X"…<|sep|>         → <function=X>   (Kimi/Moonshot)
      <|open|>argument key="K"…<|sep|>      → <parameter=K>  (Kimi/Moonshot)
      <xai:function_call name="X">          → <function=X>   (xAI/Grok)
      </xai:function_call>                  → </function>    (xAI/Grok)
    """
    content = _MINIMAX_TOOL_CALL_TAG.sub("", content)

    # xAI / Grok: rewrite <xai:function_call name="X"> … </xai:function_call> to the
    # canonical wrapper so the <function=…> parser below sees the call. Gated on the
    # exact substring so it's a no-op for every other dialect.
    if "<xai:function_call" in content or "</xai:function_call>" in content:
        content = _XAI_CALL_OPEN.sub(r"<function=\1>", content)
        content = _XAI_CALL_CLOSE.sub("</function>", content)

    # Kimi / Moonshot delimiter-token format (see the regexes above).
    if "<|open|>" in content or "<|sep|>" in content:
        content = _KIMI_SECTION_OPEN.sub("", content)
        content = _KIMI_CALL_OPEN.sub(r"<function=\1>", content)
        content = _KIMI_ARG_OPEN.sub(r"<parameter=\1>", content)
        content = _KIMI_STRAY_TOKEN.sub("", content)

    # GLM-family: rewrite the <arg_key>/<arg_value> parameter form and the
    # <tool_call>[…]NAME opener to the canonical <parameter=K>V</parameter> and
    # <function=NAME>, align a </tool_call> close to </function>, and drop any
    # stray wrapper tags so the <function=…> parser below sees the call.
    if "<tool_call>" in content or "</tool_call>" in content or "<arg_key>" in content:
        content = _GLM_ARG_PAIR.sub(r"<parameter=\1>\2</parameter>", content)
        content = _GLM_TOOL_CALL_OPEN.sub(r"<function=\1>", content)
        content = content.replace("</tool_call>", "</function>")
        content = _TOOL_CALL_TAG.sub("", content)

    # Bare-tag opener <function>NAME … — rewrite to <function=NAME>. Gated on the exact
    # "<function>" substring (canonical "<function=" and "</function>" don't contain it).
    if "<function>" in content:
        content = _FUNCTION_BARE_OPEN.sub(r"<function=\1>", content)

    if (
        "<invoke" in content
        or "<function_calls" in content
        or "<parameter name=" in content
        or "<function name=" in content
    ):
        content = _FUNCTION_CALLS_TAG.sub("", content)
        content = _INVOKE_OPEN.sub(r"<function=\1>", content)
        content = _FUNCTION_NAME_ATTR.sub(r"<function=\1>", content)
        content = _PARAM_NAME_ATTR.sub(r"<parameter=\1>", content)
        content = content.replace("</invoke>", "</function>")

    return _STRIP_TAG_QUOTES.sub(
        lambda m: f"<{m.group(1)}={m.group(2).strip().strip(chr(34) + chr(39))}>", content
    )


PENTHOUND_MODEL_MAP: dict[str, str] = {
    "claude-sonnet-4.6": "anthropic/claude-sonnet-4-6",
    "claude-opus-4.6": "anthropic/claude-opus-4-6",
    "gpt-5.2": "openai/gpt-5.2",
    "gpt-5.1": "openai/gpt-5.1",
    "gpt-5.4": "openai/gpt-5.4",
    "gemini-3-pro-preview": "gemini/gemini-3-pro-preview",
    "gemini-3-flash-preview": "gemini/gemini-3-flash-preview",
    "glm-5": "openrouter/z-ai/glm-5",
    "glm-4.7": "openrouter/z-ai/glm-4.7",
}


def resolve_penthound_model(model_name: str | None) -> tuple[str | None, str | None]:
    """Resolve a penthound/ model into names for API calls and capability lookups.

    Returns (api_model, canonical_model):
    - api_model: openai/<base> for API calls (Penthound API is OpenAI-compatible)
    - canonical_model: actual provider model name for litellm capability lookups
    Non-penthound models return the same name for both.
    """
    if not model_name or not model_name.startswith("penthound/"):
        return model_name, model_name

    base_model = model_name[6:]
    api_model = f"openai/{base_model}"
    canonical_model = PENTHOUND_MODEL_MAP.get(base_model, api_model)
    return api_model, canonical_model


def _truncate_to_first_function(content: str) -> str:
    if not content:
        return content

    function_starts = [
        match.start() for match in re.finditer(r"<function=|<invoke\s+name=", content)
    ]

    if len(function_starts) >= 2:
        second_function_start = function_starts[1]

        return content[:second_function_start].rstrip()

    return content


# Unambiguous tool-call XML markers — used to tell a *malformed* tool call (e.g. a
# sentence where the function name should be) apart from ordinary prose when nothing
# parsed. A bare "<function" is intentionally excluded (prose says "the function");
# these markers effectively never occur in normal text.
_TOOL_CALL_ATTEMPT_MARKERS = (
    "</function>",
    "<function=",
    "<function name=",
    "<function>",
    "<parameter=",
    "<parameter name=",
    "<invoke",
    "<tool_call>",
    "<|open|>",  # Kimi/Moonshot section token
    "<xai:function_call",  # xAI/Grok native tool-call opener
)


def looks_like_tool_call_attempt(content: str) -> bool:
    """True if ``content`` carries tool-call XML markers, i.e. the model was trying to
    invoke a tool. Combined with a failed parse, this distinguishes a botched tool call
    (retry-worthy) from a plain text turn (which legitimately waits for input)."""
    if not content:
        return False
    return any(marker in content for marker in _TOOL_CALL_ATTEMPT_MARKERS)


def parse_tool_invocations(content: str) -> list[dict[str, Any]] | None:
    content = normalize_tool_format(content)
    content = fix_incomplete_tool_call(content)

    tool_invocations: list[dict[str, Any]] = []

    fn_regex_pattern = r"<function=([^>]+)>\n?(.*?)</function>"
    # Tolerate a missing </parameter>: capture the value up to its close tag, the next
    # <parameter=, or the end of the function body. Long/multi-line values (esp. the
    # think tool's `thought`) often arrive unclosed; without this the value is dropped
    # and the tool is invoked with empty args (a silent, sometimes loop-inducing failure).
    fn_param_regex_pattern = r"<parameter=([^>]+)>(.*?)(?:</parameter>|(?=<parameter=)|\Z)"

    fn_matches = re.finditer(fn_regex_pattern, content, re.DOTALL)

    for fn_match in fn_matches:
        fn_name = fn_match.group(1)
        fn_body = fn_match.group(2)

        param_matches = re.finditer(fn_param_regex_pattern, fn_body, re.DOTALL)

        args = {}
        for param_match in param_matches:
            param_name = param_match.group(1)
            param_value = param_match.group(2).strip()

            param_value = html.unescape(param_value)
            args[param_name] = param_value

        if not args:
            body_stripped = html.unescape(fn_body.strip())
            if body_stripped.startswith("{"):
                try:
                    parsed = json.loads(body_stripped)
                    if isinstance(parsed, dict):
                        args = {
                            k: v if isinstance(v, str) else json.dumps(v)
                            for k, v in parsed.items()
                        }
                except (json.JSONDecodeError, ValueError):
                    pass

        tool_invocations.append({"toolName": fn_name, "args": args})

    return tool_invocations if tool_invocations else None


def fix_incomplete_tool_call(content: str) -> str:
    """Fix incomplete tool calls by adding missing closing tag.

    Handles both ``<function=…>`` and ``<invoke name="…">`` formats.
    """
    has_open = "<function=" in content or "<invoke " in content
    count_open = content.count("<function=") + content.count("<invoke ")
    has_close = "</function>" in content or "</invoke>" in content
    if has_open and count_open == 1 and not has_close:
        content = content.rstrip()
        content = content + "function>" if content.endswith("</") else content + "\n</function>"
    return content


def format_tool_call(tool_name: str, args: dict[str, Any]) -> str:
    xml_parts = [f"<function={tool_name}>"]

    for key, value in args.items():
        xml_parts.append(f"<parameter={key}>{value}</parameter>")

    xml_parts.append("</function>")

    return "\n".join(xml_parts)


def clean_content(content: str) -> str:
    if not content:
        return ""

    content = normalize_tool_format(content)
    content = fix_incomplete_tool_call(content)

    tool_pattern = r"<function=[^>]+>.*?</function>"
    cleaned = re.sub(tool_pattern, "", content, flags=re.DOTALL)

    incomplete_tool_pattern = r"<function=[^>]+>.*$"
    cleaned = re.sub(incomplete_tool_pattern, "", cleaned, flags=re.DOTALL)

    partial_tag_pattern = r"<f(?:u(?:n(?:c(?:t(?:i(?:o(?:n(?:=(?:[^>]*)?)?)?)?)?)?)?)?)?$"
    cleaned = re.sub(partial_tag_pattern, "", cleaned)

    hidden_xml_patterns = [
        r"<inter_agent_message>.*?</inter_agent_message>",
        r"<agent_completion_report>.*?</agent_completion_report>",
    ]
    for pattern in hidden_xml_patterns:
        cleaned = re.sub(pattern, "", cleaned, flags=re.DOTALL | re.IGNORECASE)

    cleaned = re.sub(r"\n\s*\n", "\n\n", cleaned)

    return cleaned.strip()
