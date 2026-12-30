"""Generate OpenAI/litellm-style JSON function schemas from the tool registry.

penthound tools are documented as prose XML in ``penthound/tools/<module>/<file>_schema.xml``
(loaded onto each registered tool as ``xml_schema``; see ``penthound.tools.registry``). The
text tool-call protocol feeds that XML to the model as prose. Native tool calling instead
needs a structured ``tools=[{type:function, function:{...}}]`` list passed to litellm.

This module converts the already-parsed XML schemas into that JSON shape. It changes no
tool signatures and is only consulted when native tool calling is enabled — the text
protocol path never calls it.
"""

from __future__ import annotations

import re
from typing import Any

from penthound.tools.registry import tools as _registered_tools


# A <parameter …> opening tag with its attributes. Descriptions are extracted separately
# by substring, never parsed as XML — the free-text bodies contain raw & and < characters
# (e.g. "backgrounding with '&'", "C-c", tmux key names) that break strict XML parsing.
_PARAM_OPEN_RE = re.compile(r"<parameter\b([^>]*)>", re.DOTALL)
_ATTR_RE = re.compile(r'(\w+)\s*=\s*"([^"]*)"')
_DESC_RE = re.compile(r"<description>(.*?)</description>", re.DOTALL)


# XML ``type="…"`` → JSON Schema ``type``. The XML uses Python-flavored names; anything
# unrecognized falls back to "string" (the safest for a text-first model, and every
# provider accepts it). Only request-parameter types matter here — <returns> types like
# "Dict[str, Any]" are never converted.
_TYPE_MAP: dict[str, str] = {
    "string": "string",
    "str": "string",
    "integer": "integer",
    "int": "integer",
    "number": "number",
    "float": "number",
    "boolean": "boolean",
    "bool": "boolean",
    "list": "array",
    "array": "array",
    "dict": "object",
    "object": "object",
}


def _json_type(xml_type: str | None) -> str:
    return _TYPE_MAP.get((xml_type or "").strip().lower(), "string")


def _param_properties(params_xml: str) -> tuple[dict[str, Any], list[str]]:
    """Parse a ``<parameters>…</parameters>`` block into (properties, required).

    Tolerant by design: each ``<parameter>`` opening tag is matched by regex (attributes
    only), and its ``<description>`` is pulled from the substring up to the next
    ``<parameter`` or the block end. The description bodies are never XML-parsed, so raw
    ``&``/``<`` characters in them don't drop the whole tool.
    """
    properties: dict[str, Any] = {}
    required: list[str] = []

    opens = list(_PARAM_OPEN_RE.finditer(params_xml))
    for i, m in enumerate(opens):
        attrs = dict(_ATTR_RE.findall(m.group(1)))
        name = attrs.get("name")
        if not name:
            continue

        prop: dict[str, Any] = {"type": _json_type(attrs.get("type"))}

        # Body runs from this tag's end to the next <parameter …> (or end of block).
        body_start = m.end()
        body_end = opens[i + 1].start() if i + 1 < len(opens) else len(params_xml)
        desc_match = _DESC_RE.search(params_xml, body_start, body_end)
        if desc_match:
            desc = desc_match.group(1).strip()
            if desc:
                prop["description"] = desc

        properties[name] = prop
        if attrs.get("required", "false").strip().lower() == "true":
            required.append(name)

    return properties, required


def _extract_block(xml: str, tag: str) -> str | None:
    """Return the first ``<tag>…</tag>`` substring (inclusive), or None.

    Done by substring scan rather than XML parsing: the stored ``<tool>`` element embeds
    ``<examples>`` blocks containing literal ``<function=…>`` / ``<parameter=…>`` text,
    which is NOT well-formed XML — parsing the whole element throws. We only need the
    ``<description>`` and ``<parameters>`` blocks, which are well-formed on their own.
    """
    open_tag = f"<{tag}>"
    close_tag = f"</{tag}>"
    start = xml.find(open_tag)
    if start == -1:
        return None
    end = xml.find(close_tag, start)
    if end == -1:
        return None
    return xml[start : end + len(close_tag)]


def _extract_top_description(tool_xml: str) -> str:
    """First ``<description>`` inside the tool (its own summary, before <parameters>)."""
    params_start = tool_xml.find("<parameters>")
    search_region = tool_xml[:params_start] if params_start != -1 else tool_xml
    match = _DESC_RE.search(search_region)
    return match.group(1).strip() if match else ""


def _tool_to_json_schema(tool: dict[str, Any]) -> dict[str, Any] | None:
    """Convert one registry entry's ``xml_schema`` into a JSON function schema.

    Returns None when the tool has no usable schema (e.g. sandbox mode, where no XML is
    attached), so the caller can skip it rather than emit a malformed entry.
    """
    name = tool.get("name")
    xml_schema = tool.get("xml_schema")
    if not name or not isinstance(xml_schema, str) or not xml_schema.strip():
        return None

    description = _extract_top_description(xml_schema)

    properties: dict[str, Any] = {}
    required: list[str] = []
    params_block = _extract_block(xml_schema, "parameters")
    if params_block is not None:
        properties, required = _param_properties(params_block)

    function: dict[str, Any] = {
        "name": str(name),
        "description": description or f"Tool {name}.",
        "parameters": {
            "type": "object",
            "properties": properties,
            "required": required,
        },
    }
    return {"type": "function", "function": function}


def tool_json_schemas() -> list[dict[str, Any]]:
    """Return JSON function schemas for every registered tool that has one.

    Ordering follows registration order. Tools without a usable XML schema are skipped.
    """
    schemas: list[dict[str, Any]] = []
    for tool in _registered_tools:
        schema = _tool_to_json_schema(tool)
        if schema is not None:
            schemas.append(schema)
    return schemas
