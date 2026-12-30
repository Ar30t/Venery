"""JSON function-schema generation for native tool calling (P0).

Native tool calling passes structured `tools=[{type:function, function:{...}}]` to litellm
instead of the text `<function=…>` protocol. These schemas are generated from the tools'
existing `_schema.xml` files. The generator must be tolerant of the free-text parameter
descriptions in that XML (they contain raw & and < characters), and must cover every
registered tool.
"""

import re

import penthound.tools  # noqa: F401 — import triggers tool registration
from penthound.tools.registry import tools as registered_tools
from penthound.tools.schema_json import (
    _json_type,
    _param_properties,
    tool_json_schemas,
)


_VALID_JSON_TYPES = {"string", "integer", "number", "boolean", "array", "object"}
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def test_every_registered_tool_gets_a_schema():
    schemas = tool_json_schemas()
    schema_names = {s["function"]["name"] for s in schemas}
    registry_names = {t["name"] for t in registered_tools}
    assert registry_names, "no tools registered — import side effect missing"
    assert registry_names == schema_names, (
        f"tools missing a schema: {sorted(registry_names - schema_names)}"
    )


def test_all_schemas_are_structurally_valid():
    for s in tool_json_schemas():
        assert s["type"] == "function"
        fn = s["function"]
        assert _NAME_RE.fullmatch(fn["name"]), f"bad tool name {fn['name']!r}"
        assert fn["description"], f"{fn['name']} has empty description"
        params = fn["parameters"]
        assert params["type"] == "object"
        assert isinstance(params["properties"], dict)
        assert isinstance(params["required"], list)
        for pname, prop in params["properties"].items():
            assert prop["type"] in _VALID_JSON_TYPES, f"{fn['name']}.{pname}: {prop['type']}"
        for req in params["required"]:
            assert req in params["properties"], f"{fn['name']}: required {req} not in properties"


def test_terminal_execute_params_survive_ampersands_in_descriptions():
    """terminal_execute's param descriptions contain raw & and <; strict XML parsing
    drops the whole tool. The tolerant parser must still recover every parameter."""
    te = next(s for s in tool_json_schemas() if s["function"]["name"] == "terminal_execute")
    props = te["function"]["parameters"]["properties"]
    assert set(props) == {"command", "is_input", "timeout", "terminal_id", "no_enter"}
    assert te["function"]["parameters"]["required"] == ["command"]
    assert props["command"]["type"] == "string"
    assert props["is_input"]["type"] == "boolean"
    assert props["timeout"]["type"] == "number"
    assert "description" in props["command"]


def test_think_single_required_param():
    th = next(s for s in tool_json_schemas() if s["function"]["name"] == "think")
    props = th["function"]["parameters"]["properties"]
    assert list(props) == ["thought"]
    assert props["thought"]["type"] == "string"
    assert th["function"]["parameters"]["required"] == ["thought"]


def test_examples_block_not_mistaken_for_parameters():
    """The <examples> blocks contain literal <parameter=thought> text-protocol markup.
    That must NOT leak into the JSON parameter list."""
    th = next(s for s in tool_json_schemas() if s["function"]["name"] == "think")
    # only the real declared param, not anything scraped from the example body
    assert list(th["function"]["parameters"]["properties"]) == ["thought"]


def test_type_map_defaults_unknown_to_string():
    assert _json_type("string") == "string"
    assert _json_type("integer") == "integer"
    assert _json_type("int") == "integer"
    assert _json_type("number") == "number"
    assert _json_type("boolean") == "boolean"
    assert _json_type("list") == "array"
    assert _json_type("dict") == "object"
    assert _json_type("Dict[str, Any]") == "string"  # unknown → safe default
    assert _json_type(None) == "string"
    assert _json_type("") == "string"


def test_param_properties_tolerates_raw_ampersand():
    block = (
        "<parameters>"
        '<parameter name="cmd" type="string" required="true">'
        "<description>run in background with '&'.</description>"
        "</parameter>"
        '<parameter name="n" type="integer" required="false">'
        "<description>count</description>"
        "</parameter>"
        "</parameters>"
    )
    props, required = _param_properties(block)
    assert set(props) == {"cmd", "n"}
    assert props["cmd"]["type"] == "string"
    assert props["n"]["type"] == "integer"
    assert required == ["cmd"]
