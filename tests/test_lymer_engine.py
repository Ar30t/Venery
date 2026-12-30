"""Tests for the Lymer engine's deterministic helpers (no LLM calls)."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast

import pytest

from lymer import engine as ot_engine
from lymer.engine import (
    ThreatModelError,
    _coerce_level,
    _coerce_severity,
    _coerce_stride,
    _extract_json,
    _model_supports,
    _normalize,
    _stable_id,
    risk_from_matrix,
)
from lymer.schemas import Component, Evidence, Threat, ThreatModelResult, coerce_kind


if TYPE_CHECKING:
    from penthound.llm.config import LLMConfig


# --------------------------------------------------------------------------- #
# _extract_json
# --------------------------------------------------------------------------- #
def test_extract_json_plain_object() -> None:
    assert _extract_json('{"name": "x", "n": 1}') == {"name": "x", "n": 1}


def test_extract_json_strips_json_fence() -> None:
    assert _extract_json('```json\n{"a": 1}\n```') == {"a": 1}


def test_extract_json_strips_bare_fence() -> None:
    assert _extract_json('```\n{"a": 1}\n```') == {"a": 1}


def test_extract_json_recovers_from_surrounding_prose() -> None:
    # Model adds chatter around the object; brace fallback should recover it.
    assert _extract_json('Sure, here it is: {"a": 1} — hope that helps!') == {"a": 1}


def test_extract_json_repairs_unescaped_quote() -> None:
    # Model emitted an unescaped inner quote — json.loads can't, repair can.
    assert _extract_json('{"a": "the "admin" role", "b": 1}') == {"a": 'the "admin" role', "b": 1}


def test_extract_json_repairs_missing_comma() -> None:
    assert _extract_json('{"a": 1 "b": 2}') == {"a": 1, "b": 2}


def test_extract_json_repairs_trailing_comma() -> None:
    assert _extract_json('{"threats": [{"x": 1},]}') == {"threats": [{"x": 1}]}


def test_extract_json_repairs_defect_inside_fence() -> None:
    # Fence stripped first, then the fenced-but-malformed body is repaired.
    assert _extract_json('```json\n{"a": 1 "b": 2}\n```') == {"a": 1, "b": 2}


def test_extract_json_valid_never_hits_repair() -> None:
    # Well-formed JSON must parse on the first json.loads — byte-identical, no repair.
    assert _extract_json('{"threats": [{"title": "x", "n": 1}]}') == {
        "threats": [{"title": "x", "n": 1}]
    }


def test_extract_json_repairs_truncated_object() -> None:
    # The real-world failure: a large response cut off mid-object. Repair recovers the
    # well-formed prefix into a dict instead of crashing the job.
    out = _extract_json('{"threats": [{"title": "SQLi", "severity": "high"')
    assert isinstance(out, dict)
    assert "threats" in out


def test_extract_json_array_passthrough() -> None:
    # A valid JSON array parses on the first json.loads and passes through unchanged;
    # _normalize is what rejects a non-object downstream, not _extract_json.
    assert _extract_json('[{"a": 1}]') == [{"a": 1}]


def test_extract_json_unrecoverable_raises_threatmodelerror() -> None:
    # Nothing to recover -> a clean ThreatModelError, not a raw JSONDecodeError, and no
    # chained cause (JSONDecodeError.doc would carry the raw model output).
    with pytest.raises(ThreatModelError, match="did not return valid JSON") as exc:
        _extract_json("I could not produce JSON, sorry.")
    assert exc.value.__cause__ is None


def test_json_error_context_redacts_and_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    # The logged context window must be bounded (~2*radius) AND routed through
    # redaction, so raw/secret model output can't leak into logs on a parse failure.
    seen: dict[str, str] = {}

    def fake_redact(text: str) -> tuple[str, int]:
        seen["text"] = text
        return ("<REDACTED>", 1)

    monkeypatch.setattr(ot_engine, "redact_secrets", fake_redact)
    out = ot_engine._json_error_context("x" * 500, pos=250, radius=50)
    assert len(seen["text"]) <= 100  # window bounded to 2*radius
    assert "<REDACTED>" in out
    assert out.startswith("...")
    assert out.endswith("...")


def test_extract_json_raises_when_no_object() -> None:
    with pytest.raises(ThreatModelError):
        _extract_json("there is no json here")


# --------------------------------------------------------------------------- #
# enum coercion
# --------------------------------------------------------------------------- #
def test_coerce_level_passthrough_and_aliases() -> None:
    assert _coerce_level("high") == "high"
    assert _coerce_level("Critical") == "high"  # alias, case-insensitive
    assert _coerce_level("moderate") == "medium"
    assert _coerce_level("MED") == "medium"


def test_coerce_level_unknown_and_empty_default_to_medium() -> None:
    assert _coerce_level("banana") == "medium"
    assert _coerce_level("") == "medium"
    assert _coerce_level(None) == "medium"


def test_coerce_severity_passthrough_and_aliases() -> None:
    assert _coerce_severity("critical") == "critical"
    assert _coerce_severity("informational") == "info"
    assert _coerce_severity("warning") == "low"
    assert _coerce_severity("nonsense") == "medium"


def test_coerce_stride_canonicalizes() -> None:
    assert _coerce_stride("dos") == "Denial of Service"
    assert _coerce_stride("privilege escalation") == "Elevation of Privilege"
    assert _coerce_stride("Spoofing") == "Spoofing"
    assert _coerce_stride("made up") == "Tampering"  # safe default


# --------------------------------------------------------------------------- #
# _normalize
# --------------------------------------------------------------------------- #
def _minimal_data() -> dict:
    return {"name": "Sys", "summary": "s", "components": [], "threats": []}


def test_normalize_rejects_non_dict() -> None:
    with pytest.raises(ThreatModelError):
        _normalize(["not", "a", "dict"], None)  # type: ignore[arg-type]


def test_normalize_applies_fallback_name() -> None:
    result = _normalize(_minimal_data(), "Override")
    assert result.name == "Override"


def test_normalize_keeps_model_name_when_no_fallback() -> None:
    result = _normalize(_minimal_data(), None)
    assert result.name == "Sys"


def test_normalize_drops_malformed_flows() -> None:
    data = _minimal_data()
    data["data_flows"] = [
        {"source": "A", "target": "B", "label": "ok"},
        {"source": "A"},  # missing target
        {"target": "B"},  # missing source
        "not-a-dict",
    ]
    result = _normalize(data, None)
    assert len(result.data_flows) == 1
    assert (result.data_flows[0].source, result.data_flows[0].target) == ("A", "B")


def test_normalize_coerces_loose_threat_enums() -> None:
    data = _minimal_data()
    data["threats"] = [
        {
            "title": "T",
            "component": "C",
            "stride": "dos",
            "description": "d",
            "likelihood": "very high",
            "impact": "critical",
            "severity": "informational",
        }
    ]
    threat = _normalize(data, None).threats[0]
    assert threat.stride == "Denial of Service"
    assert threat.likelihood == "high"
    assert threat.impact == "high"
    # Severity is COMPUTED from likelihood x impact (high x high -> critical), so it
    # can no longer contradict its own inputs; the model's value is kept as advisory.
    assert threat.severity == "critical"
    assert threat.llm_severity == "info"
    # Every normalized threat gets a stable identity (16-hex sha prefix).
    assert len(threat.stable_id) == 16


def test_normalize_sorts_threats_by_severity_desc() -> None:
    # Severity is derived from likelihood x impact, so drive it via L/I here.
    data = _minimal_data()
    data["threats"] = [
        {
            "title": "low",
            "component": "C",
            "stride": "Tampering",
            "description": "d",
            "likelihood": "low",
            "impact": "medium",  # -> low
        },
        {
            "title": "crit",
            "component": "C",
            "stride": "Tampering",
            "description": "d",
            "likelihood": "high",
            "impact": "high",  # -> critical
        },
        {
            "title": "med",
            "component": "C",
            "stride": "Tampering",
            "description": "d",
            "likelihood": "medium",
            "impact": "medium",  # -> medium
        },
    ]
    titles = [t.title for t in _normalize(data, None).threats]
    assert titles == ["crit", "med", "low"]


# --------------------------------------------------------------------------- #
# risk_from_matrix / _stable_id
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("likelihood", "impact", "expected"),
    [
        ("high", "high", "critical"),
        ("high", "medium", "high"),
        ("medium", "high", "high"),
        ("high", "low", "medium"),
        ("low", "high", "medium"),
        ("medium", "medium", "medium"),
        ("medium", "low", "low"),
        ("low", "medium", "low"),
        ("low", "low", "info"),
    ],
)
def test_risk_from_matrix_bands(likelihood: str, impact: str, expected: str) -> None:
    assert risk_from_matrix(likelihood, impact) == expected


def test_risk_from_matrix_is_symmetric() -> None:
    for a in ("low", "medium", "high"):
        for b in ("low", "medium", "high"):
            assert risk_from_matrix(a, b) == risk_from_matrix(b, a)


def test_risk_from_matrix_coerces_loose_inputs() -> None:
    # "critical"/"none" aren't valid levels; they coerce to high/low before lookup.
    assert risk_from_matrix("very high", "critical") == "critical"
    assert risk_from_matrix("negligible", "none") == "info"


def test_stable_id_is_deterministic_and_reword_tolerant() -> None:
    a = _stable_id("API", "Spoofing", "JWT forgery")
    b = _stable_id("api", "spoofing", "  JWT   forgery! ")  # case/space/punct noise
    assert a == b
    assert len(a) == 16


def test_stable_id_changes_with_component_or_stride() -> None:
    base = _stable_id("API", "Spoofing", "JWT forgery")
    assert _stable_id("DB", "Spoofing", "JWT forgery") != base
    assert _stable_id("API", "Tampering", "JWT forgery") != base


def test_stable_id_distinguishes_non_ascii_titles() -> None:
    # Non-Latin / accented content must survive normalization, not collapse to one id.
    assert _stable_id("c", "Spoofing", "attack 攻撃") != _stable_id("c", "Spoofing", "attack")
    assert _stable_id("c", "Spoofing", "ataque café") != _stable_id("c", "Spoofing", "ataque")


# --------------------------------------------------------------------------- #
# Phase 2: kind coercion, boundary-crossing flows, coverage matrix
# --------------------------------------------------------------------------- #
def test_coerce_kind_maps_loose_values_onto_closed_set() -> None:
    assert coerce_kind("entity") == "external_entity"
    assert coerce_kind("store") == "data_store"
    assert coerce_kind("Data Store") == "data_store"
    assert coerce_kind("flow") == "data_flow"
    assert coerce_kind("process") == "process"
    assert coerce_kind("microservice") == "process"  # unknown -> process
    assert coerce_kind("") == "process"


def test_normalize_marks_boundary_crossing_flows() -> None:
    data = {
        "name": "Sys",
        "summary": "s",
        "components": [
            {"name": "Browser", "kind": "entity", "zone": "Internet"},
            {"name": "API", "kind": "process", "zone": "Application"},
            {"name": "DB", "kind": "store", "zone": "Application"},
        ],
        "data_flows": [
            {"source": "Browser", "target": "API", "label": "HTTPS"},  # crosses
            {"source": "API", "target": "DB", "label": "SQL"},  # same zone
            {"source": "API", "target": "Ghost", "label": "x"},  # undeclared endpoint
        ],
        "threats": [],
    }
    result = _normalize(data, None)
    flows = {(f.source, f.target): f for f in result.data_flows}
    assert flows[("Browser", "API")].crosses_boundary is True
    assert flows[("Browser", "API")].source_zone == "Internet"
    assert flows[("API", "DB")].crosses_boundary is False
    assert flows[("API", "Ghost")].crosses_boundary is False  # no zone -> not crossing
    assert result.model_quality["flows_crossing_boundaries"] == 1
    # kind coercion applied through pydantic validation
    assert {c.name: c.kind for c in result.components} == {
        "Browser": "external_entity",
        "API": "process",
        "DB": "data_store",
    }


def test_normalize_builds_stride_per_element_coverage_matrix() -> None:
    data = {
        "name": "Sys",
        "summary": "s",
        "components": [
            {"name": "API", "kind": "process", "zone": "App"},  # all six applicable
            {"name": "Users", "kind": "entity", "zone": "Internet"},  # only S, R apply
        ],
        "threats": [
            {
                "title": "spoof",
                "component": "API",
                "stride": "Spoofing",
                "description": "d",
                "likelihood": "high",
                "impact": "high",
            }
        ],
        "not_applicable": [{"component": "API", "stride": "Repudiation", "reason": "audit n/a"}],
    }
    result = _normalize(data, None)
    cov = {(c.component, c.stride): c.status for c in result.coverage}
    assert cov[("API", "Spoofing")] == "enumerated"  # threat exists
    assert cov[("API", "Repudiation")] == "not_applicable"  # model-declared N/A
    assert cov[("API", "Tampering")] == "gap"  # applicable, no threat
    assert cov[("Users", "Tampering")] == "not_applicable"  # N/A for external_entity
    assert cov[("Users", "Spoofing")] == "gap"  # applicable to entity, no threat
    assert len(result.coverage) == 12  # 6 STRIDE x 2 components
    # gaps: API {T,I,D,E}=4 + Users {S,R}=2 = 6
    assert result.model_quality["coverage_gaps"] == 6


def test_normalize_dedupes_colliding_stable_ids() -> None:
    # Two titles that normalize identically collapse to one stable_id; keep one
    # (the higher-severity instance) so rows/diff/status stay 1:1 with stable_id.
    data = _minimal_data()
    data["components"] = [{"name": "API", "kind": "process", "zone": "App"}]
    data["threats"] = [
        {
            "title": "SQL injection!",
            "component": "API",
            "stride": "Tampering",
            "description": "a",
            "likelihood": "low",
            "impact": "low",
        },
        {
            "title": "SQL Injection",
            "component": "API",
            "stride": "Tampering",
            "description": "b",
            "likelihood": "high",
            "impact": "high",
        },
    ]
    threats = _normalize(data, None).threats
    assert len(threats) == 1
    assert threats[0].severity == "critical"  # high x high kept over low x low


def test_normalize_validates_standards_tags() -> None:
    data = {
        "name": "Sys",
        "summary": "s",
        "components": [{"name": "API", "kind": "process", "zone": "App"}],
        "threats": [
            {
                "title": "SQLi",
                "component": "API",
                "stride": "Tampering",
                "description": "d",
                "cwe": ["CWE-89", "CWE-99999"],  # unknown dropped
                "owasp": ["A3"],  # normalized
                "attack": ["T1190.001"],  # sub-technique folded
                "capec": ["garbage"],  # junk dropped
            }
        ],
    }
    t = _normalize(data, None).threats[0]
    assert t.cwe == ["CWE-89"]
    assert t.owasp == ["A03:2021"]
    assert t.attack == ["T1190"]
    assert t.capec == []


def test_normalize_resolves_attack_path_steps_and_drops_dangling() -> None:
    data = _minimal_data()
    data["components"] = [{"name": "API", "kind": "process", "zone": "App"}]
    data["threats"] = [
        {"title": "JWT forgery", "component": "API", "stride": "Spoofing", "description": "d"},
        {
            "title": "IDOR",
            "component": "API",
            "stride": "Elevation of Privilege",
            "description": "d",
        },
    ]
    data["attack_paths"] = [
        {
            "name": "Account takeover",
            "objective": "read others' data",
            "steps": ["jwt forgery", "IDOR", "nonexistent threat"],  # last is dangling
        },
        {"name": "too short", "steps": ["JWT forgery"]},  # <2 resolved -> dropped
    ]
    result = _normalize(data, None)
    assert len(result.attack_paths) == 1
    path = result.attack_paths[0]
    assert path.name == "Account takeover"
    ids = {t.stable_id for t in result.threats}
    assert len(path.steps) == 2  # two real titles resolved, dangling dropped
    assert all(s in ids for s in path.steps)
    assert result.model_quality["attack_paths"] == 1


def test_normalize_survives_malformed_attack_paths() -> None:
    # A malformed path (missing name / bad shape) must not fail validation and
    # discard the whole model — it is sanitized, not fatal.
    data = _minimal_data()
    data["components"] = [{"name": "API", "kind": "process", "zone": "App"}]
    data["threats"] = [
        {"title": "A", "component": "API", "stride": "Spoofing", "description": "d"},
        {"title": "B", "component": "API", "stride": "Tampering", "description": "d"},
    ]
    data["attack_paths"] = [
        {"objective": "o", "steps": ["A", "B"]},  # missing name -> fallback
        "not-a-dict",  # ignored
        {"name": "bad steps", "steps": "A,B"},  # steps not a list -> dropped (0 steps)
    ]
    result = _normalize(data, None)  # must not raise
    assert len(result.threats) == 2  # the model is preserved
    assert len(result.attack_paths) == 1
    assert result.attack_paths[0].name == "Attack path"


def test_normalize_attack_path_resolves_duplicate_titles_to_distinct_threats() -> None:
    data = _minimal_data()
    data["components"] = [
        {"name": "API", "kind": "process", "zone": "App"},
        {"name": "Mobile", "kind": "external_entity", "zone": "Internet"},
    ]
    data["threats"] = [
        {"title": "Token theft", "component": "API", "stride": "Spoofing", "description": "d"},
        {"title": "Token theft", "component": "Mobile", "stride": "Spoofing", "description": "d"},
    ]
    data["attack_paths"] = [{"name": "ATO", "steps": ["Token theft", "Token theft"]}]
    result = _normalize(data, None)
    assert len(result.attack_paths) == 1
    steps = result.attack_paths[0].steps
    assert len(steps) == 2
    assert steps[0] != steps[1]  # resolved to the two DISTINCT threats, not collapsed


def test_normalize_counts_ungrounded_threats() -> None:
    data = {
        "name": "Sys",
        "summary": "s",
        "components": [{"name": "API", "kind": "process", "zone": "App"}],
        "threats": [
            {"title": "real", "component": "API", "stride": "Spoofing", "description": "d"},
            {"title": "ghost", "component": "Nope", "stride": "Tampering", "description": "d"},
        ],
    }
    result = _normalize(data, None)
    assert result.model_quality["ungrounded_threats"] == 1


# --------------------------------------------------------------------------- #
# _model_supports
# --------------------------------------------------------------------------- #
def _probe_true(model: str) -> bool:
    return True


def _probe_false(model: str) -> bool:
    return False


def _probe_raises(model: str) -> bool:
    raise RuntimeError("litellm cannot map this model")


def test_model_supports_truthy_and_falsey() -> None:
    assert _model_supports(_probe_true, "claude-x") is True
    assert _model_supports(_probe_false, "gpt-x") is False


def test_model_supports_swallows_probe_errors() -> None:
    # Unknown models make litellm's probes raise; we must treat that as "no".
    assert _model_supports(_probe_raises, "totally-made-up") is False


# --------------------------------------------------------------------------- #
# P4: prompt-injection delimiting of the untrusted source (flag-gated)
# --------------------------------------------------------------------------- #
def test_wrap_untrusted_is_flag_gated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PENTHOUND_LYMER_INJECTION_DELIMIT", raising=False)
    assert ot_engine._wrap_untrusted("hello") == "hello"  # OFF -> passthrough (byte-identical)
    monkeypatch.setenv("PENTHOUND_LYMER_INJECTION_DELIMIT", "true")
    wrapped = ot_engine._wrap_untrusted("hello world")
    assert "<UNTRUSTED_SOURCE>" in wrapped
    assert "</UNTRUSTED_SOURCE>" in wrapped
    assert "hello world" in wrapped
    assert "instructions" in wrapped.lower()  # the data-not-instructions note


# --------------------------------------------------------------------------- #
# P5: evidence anchor validation against the (post-redaction) source
# --------------------------------------------------------------------------- #
def _result_with_evidence(*locators: str) -> ThreatModelResult:
    return ThreatModelResult(
        name="S",
        summary="s",
        components=[Component(name="API")],
        threats=[
            Threat(
                title="T",
                component="API",
                stride="Spoofing",
                description="d",
                evidence=[Evidence(locator=loc) for loc in locators],
            )
        ],
    )


def test_validate_evidence_flags_and_counts_default_keep(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PENTHOUND_LYMER_DROP_UNGROUNDED_EVIDENCE", raising=False)
    result = _result_with_evidence("def login(): pass", "not in the source at all")
    ot_engine._validate_evidence(result, "the source has def login(): pass in it")
    ev = result.threats[0].evidence
    # Default policy KEEPS both, flagging the unverifiable one rather than dropping it.
    assert [(e.locator, e.verified) for e in ev] == [
        ("def login(): pass", True),
        ("not in the source at all", False),
    ]
    assert result.model_quality["ungrounded_evidence"] == 1


def test_validate_evidence_drops_unverified_when_flag_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PENTHOUND_LYMER_DROP_UNGROUNDED_EVIDENCE", "true")
    result = _result_with_evidence("real snippet", "fabricated")
    ot_engine._validate_evidence(result, "contains real snippet here")
    ev = result.threats[0].evidence
    assert len(ev) == 1
    assert ev[0].verified is True  # unverified item dropped
    assert result.model_quality["ungrounded_evidence"] == 1  # but still counted


def test_validate_evidence_noop_without_evidence() -> None:
    result = _result_with_evidence()  # a threat with no evidence
    ot_engine._validate_evidence(result, "any source text")
    assert result.model_quality["ungrounded_evidence"] == 0
    assert result.threats[0].evidence == []


def test_validate_evidence_accumulates_across_threats_and_empties(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PENTHOUND_LYMER_DROP_UNGROUNDED_EVIDENCE", "true")
    result = ThreatModelResult(
        name="S",
        summary="s",
        components=[Component(name="API")],
        threats=[
            Threat(
                title="A",
                component="API",
                stride="Spoofing",
                description="d",
                evidence=[Evidence(locator="grounded snippet"), Evidence(locator="fabricated one")],
            ),
            Threat(
                title="B",
                component="API",
                stride="Tampering",
                description="d",
                evidence=[Evidence(locator="also fabricated")],
            ),
        ],
    )
    ot_engine._validate_evidence(result, "source contains grounded snippet only")
    # Threat A keeps its one verified item; threat B's sole unverified item drops -> [].
    assert [e.locator for e in result.threats[0].evidence] == ["grounded snippet"]
    assert result.threats[1].evidence == []
    # The counter accumulates across BOTH threats.
    assert result.model_quality["ungrounded_evidence"] == 2


def test_validate_evidence_rejects_too_short_locator() -> None:
    result = _result_with_evidence("e")  # a 1-char fragment is a substring of almost anything
    ot_engine._validate_evidence(result, "the source has an e and much more")
    assert result.threats[0].evidence[0].verified is False  # too short to trust
    assert result.model_quality["ungrounded_evidence"] == 1


def test_validate_evidence_empty_source_marks_all_unverified() -> None:
    result = _result_with_evidence("some locator here")
    ot_engine._validate_evidence(result, "")
    assert result.threats[0].evidence[0].verified is False
    assert result.model_quality["ungrounded_evidence"] == 1


# --------------------------------------------------------------------------- #
# _build_call_args — byte-identity of the litellm.acompletion kwargs.
# Guards the seam refactor: dropping num_retries, the temperature/reasoning gate,
# or the api_key/base wiring would change what actually hits the provider.
# --------------------------------------------------------------------------- #
def _fake_cfg(**over: object) -> LLMConfig:
    base: dict[str, object] = {
        "litellm_model": "anthropic/claude-x",
        "canonical_model": "claude-x",
        "timeout": 300,
        "api_key": "sk-test",
        "api_base": "https://api.example.com",
    }
    base.update(over)
    return cast("LLMConfig", SimpleNamespace(**base))


def test_build_call_args_reasoning_model_is_byte_identical(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ot_engine, "_model_supports", lambda *_: True)
    args = ot_engine._build_call_args("SYS", "USER", _fake_cfg())
    assert args == {
        "model": "anthropic/claude-x",
        "messages": [
            {"role": "system", "content": "SYS"},
            {"role": "user", "content": "USER"},
        ],
        "timeout": 300,
        "num_retries": 2,
        "reasoning_effort": "low",  # reasoning model -> low effort, no temperature
        "api_key": "sk-test",
        "api_base": "https://api.example.com",
    }


def test_build_call_args_non_reasoning_model_sets_temperature(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ot_engine, "_model_supports", lambda *_: False)
    args = ot_engine._build_call_args("SYS", "USER", _fake_cfg())
    assert "reasoning_effort" not in args
    assert args["temperature"] == 0.2


def test_build_call_args_omits_absent_key_and_base(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ot_engine, "_model_supports", lambda *_: False)
    args = ot_engine._build_call_args("SYS", "USER", _fake_cfg(api_key="", api_base=""))
    assert "api_key" not in args
    assert "api_base" not in args


def test_build_call_args_model_override_probes_the_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, str] = {}

    def probe(_check: object, model: str) -> bool:
        seen["model"] = model
        return False

    monkeypatch.setattr(ot_engine, "_model_supports", probe)
    args = ot_engine._build_call_args("SYS", "USER", _fake_cfg(), model="anthropic/other")
    assert args["model"] == "anthropic/other"  # override wins over cfg.litellm_model
    assert seen["model"] == "anthropic/other"  # capability probe runs against the override


# --------------------------------------------------------------------------- #
# P0 commit 2: schema back-compat + evidence sanitization
# --------------------------------------------------------------------------- #
def test_normalize_sanitizes_malformed_evidence() -> None:
    data = _minimal_data()
    data["components"] = [{"name": "API", "kind": "process", "zone": "App"}]
    data["threats"] = [
        {
            "title": "SQLi",
            "component": "API",
            "stride": "Tampering",
            "description": "d",
            "evidence": [
                {"source": "db.py", "locator": "db.py:42"},  # well-formed -> kept
                {"nope": 1},  # no source/locator -> dropped
                "handlers/auth.py:10",  # bare string -> kept as a locator
                123,  # junk -> dropped
            ],
        }
    ]
    t = _normalize(data, None).threats[0]
    assert [(e.source, e.locator) for e in t.evidence] == [
        ("db.py", "db.py:42"),
        ("", "handlers/auth.py:10"),
    ]
    assert all(e.verified is False for e in t.evidence)


def test_normalize_evidence_verified_coercion() -> None:
    # A real JSON bool stays True; the STRING "false" must not become True (plain
    # bool("false") is truthy — the _as_bool guard prevents that).
    data = _minimal_data()
    data["components"] = [{"name": "API", "kind": "process", "zone": "App"}]
    data["threats"] = [
        {
            "title": "T",
            "component": "API",
            "stride": "Spoofing",
            "description": "d",
            "evidence": [
                {"source": "a", "locator": "b", "verified": True},
                {"source": "c", "locator": "d", "verified": "false"},
            ],
        }
    ]
    assert [e.verified for e in _normalize(data, None).threats[0].evidence] == [True, False]


def test_normalize_defaults_evidence_empty_when_absent() -> None:
    data = _minimal_data()
    data["components"] = [{"name": "API", "kind": "process", "zone": "App"}]
    data["threats"] = [{"title": "T", "component": "API", "stride": "Spoofing", "description": "d"}]
    assert _normalize(data, None).threats[0].evidence == []


def test_component_coerces_data_classification() -> None:
    data = _minimal_data()
    data["components"] = [
        {"name": "A", "kind": "store", "zone": "Z", "data_classification": "PII"},
        {"name": "B", "kind": "store", "zone": "Z", "data_classification": "banana"},
        {"name": "C", "kind": "store", "zone": "Z"},
    ]
    by = {c.name: c.data_classification for c in _normalize(data, None).components}
    assert by == {"A": "confidential", "B": "", "C": ""}


def test_old_snapshot_loads_with_new_field_defaults() -> None:
    # A ThreatModelResult serialized before P0-2 (no evidence / data_classification /
    # stage_stats) must still deserialize, with the new fields at their empty defaults.
    old = json.dumps(
        {
            "name": "Sys",
            "summary": "s",
            "components": [{"name": "API", "kind": "process", "zone": "App"}],
            "threats": [
                {"title": "T", "component": "API", "stride": "Spoofing", "description": "d"}
            ],
        }
    )
    r = ThreatModelResult.model_validate_json(old)
    assert r.stage_stats == {}
    assert r.components[0].data_classification == ""
    assert r.threats[0].evidence == []


# --------------------------------------------------------------------------- #
# P2: coverage-gaming N/A counters (always-on) + grounded severity (flag-gated)
# --------------------------------------------------------------------------- #
def test_enrich_splits_structural_and_model_declared_na() -> None:
    data = _minimal_data()
    data["components"] = [{"name": "User", "kind": "external_entity", "zone": "Internet"}]
    data["threats"] = [
        {"title": "repudiate", "component": "User", "stride": "Repudiation", "description": "d"}
    ]
    data["not_applicable"] = [{"component": "User", "stride": "Spoofing", "reason": "n/a"}]
    mq = _normalize(data, None).model_quality
    assert mq["structural_not_applicable"] == 4  # T, I, D, E don't apply to an entity
    assert mq["model_declared_not_applicable"] == 1  # Spoofing applies but was declared N/A


def test_enrich_coverage_gaming_warning_trips_past_cap() -> None:
    # A process has all 6 STRIDE applicable; the default cap 0.2 -> threshold 1.2 cells.
    def _mq(*na_strides: str) -> dict[str, int]:
        data = _minimal_data()
        data["components"] = [{"name": "API", "kind": "process", "zone": "App"}]
        data["threats"] = [
            {"title": "t", "component": "API", "stride": "Tampering", "description": "d"}
        ]
        data["not_applicable"] = [
            {"component": "API", "stride": s, "reason": "n/a"} for s in na_strides
        ]
        return _normalize(data, None).model_quality

    assert _mq("Spoofing")["coverage_gaming_warning"] == 0  # 1 <= 1.2
    two = _mq("Spoofing", "Repudiation")
    assert two["model_declared_not_applicable"] == 2
    assert two["coverage_gaming_warning"] == 1  # 2 > 1.2


def test_enrich_gaming_warning_boundary_is_strict() -> None:
    # Integer threshold to pin the strict `>` (not `>=`): 1 process (6) + 2 entities
    # (2 each) = applicable_total 10; cap 0.2 -> threshold exactly 2.0.
    def _mq(na: list[tuple[str, str]]) -> dict[str, int]:
        data = _minimal_data()
        data["components"] = [
            {"name": "API", "kind": "process", "zone": "App"},
            {"name": "U1", "kind": "external_entity", "zone": "Net"},
            {"name": "U2", "kind": "external_entity", "zone": "Net"},
        ]
        data["threats"] = [
            {"title": "t", "component": "API", "stride": "Tampering", "description": "d"}
        ]
        data["not_applicable"] = [{"component": c, "stride": s, "reason": "x"} for c, s in na]
        return _normalize(data, None).model_quality

    at_cap = _mq([("U1", "Spoofing"), ("U2", "Spoofing")])
    assert at_cap["model_declared_not_applicable"] == 2
    assert at_cap["coverage_gaming_warning"] == 0  # 2 is NOT > 2.0 (strict)
    over = _mq([("U1", "Spoofing"), ("U2", "Spoofing"), ("U1", "Repudiation")])
    assert over["model_declared_not_applicable"] == 3
    assert over["coverage_gaming_warning"] == 1  # 3 > 2.0


def test_grounded_severity_ceiling_records_audit_without_bump(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PENTHOUND_LYMER_GROUNDED_SEVERITY", "true")
    data = _minimal_data()
    data["components"] = [
        {"name": "Vault", "kind": "data_store", "zone": "Data", "data_classification": "restricted"}
    ]
    data["threats"] = [
        {
            "title": "read",
            "component": "Vault",
            "stride": "Information Disclosure",
            "description": "d",
            "likelihood": "high",
            "impact": "high",
        }
    ]
    t = _normalize(data, None).threats[0]
    # Already at the ceiling: no bump, llm_impact stays None, severity unchanged, but the
    # audit trail still records that grounding was applied.
    assert (t.impact, t.llm_impact) == ("high", None)
    assert t.severity == risk_from_matrix("high", "high")
    assert "already at" in t.rationale


def test_grounded_severity_two_reasons_bump_once_and_preserve_model_rationale(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PENTHOUND_LYMER_GROUNDED_SEVERITY", "true")
    data = _minimal_data()
    data["components"] = [
        {"name": "Ext", "kind": "external_entity", "zone": "Internet"},
        {
            "name": "Store",
            "kind": "data_store",
            "zone": "Data",
            "data_classification": "restricted",
        },
    ]
    data["data_flows"] = [{"source": "Ext", "target": "Store", "label": "x"}]  # crosses
    data["threats"] = [
        {
            "title": "tamper",
            "component": "Store",
            "stride": "Tampering",
            "description": "d",
            "likelihood": "low",
            "impact": "low",
            "rationale": "model reason",
        }
    ]
    t = _normalize(data, None).threats[0]
    # restricted (integrity consequence -> sensitive) AND boundary-crossing: both reasons
    # fire but the bump is a SINGLE band (low -> medium, never straight to high).
    assert (t.impact, t.llm_impact) == ("medium", "low")
    assert "sensitive data" in t.rationale
    assert "boundary-crossing" in t.rationale
    assert "model reason" in t.rationale  # the model's own justification is preserved


def _sensitive_store_data() -> dict:
    data = _minimal_data()
    data["components"] = [
        {
            "name": "Vault",
            "kind": "data_store",
            "zone": "Data",
            "data_classification": "confidential",
        }
    ]
    data["threats"] = [
        {
            "title": "read secrets",
            "component": "Vault",
            "stride": "Information Disclosure",
            "description": "d",
            "likelihood": "medium",
            "impact": "medium",
        },
        {
            "title": "flood",
            "component": "Vault",
            "stride": "Denial of Service",
            "description": "d",
            "likelihood": "medium",
            "impact": "medium",
        },
    ]
    return data


def test_grounded_severity_consequence_class_distinguishes_categories(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PENTHOUND_LYMER_GROUNDED_SEVERITY", "true")
    by_stride = {t.stride: t for t in _normalize(_sensitive_store_data(), None).threats}
    info = by_stride["Information Disclosure"]
    dos = by_stride["Denial of Service"]
    # Confidentiality impact on sensitive data -> impact bumped, severity recomputed,
    # original kept on llm_impact, and the invariant severity==risk_from_matrix holds.
    assert (info.impact, info.llm_impact) == ("high", "medium")
    assert info.severity == risk_from_matrix("medium", "high")
    # Availability (DoS) on the SAME sensitive store is NOT bumped by sensitivity —
    # this is the whole point of the consequence-class dimension.
    assert (dos.impact, dos.llm_impact) == ("medium", None)
    assert dos.severity == risk_from_matrix("medium", "medium")


def test_grounded_severity_boundary_exposure_bumps_any_consequence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PENTHOUND_LYMER_GROUNDED_SEVERITY", "true")
    data = _minimal_data()
    data["components"] = [
        {"name": "Edge", "kind": "external_entity", "zone": "Internet"},
        {"name": "API", "kind": "process", "zone": "App"},
    ]
    data["data_flows"] = [{"source": "Edge", "target": "API", "label": "HTTPS"}]  # crosses
    data["threats"] = [
        {
            "title": "flood the api",
            "component": "API",
            "stride": "Denial of Service",
            "description": "d",
            "likelihood": "low",
            "impact": "low",
        }
    ]
    dos = _normalize(data, None).threats[0]
    # API is a boundary-crossing endpoint -> exposure bumps even a DoS (low -> medium).
    assert (dos.impact, dos.llm_impact) == ("medium", "low")
    assert dos.severity == risk_from_matrix("low", "medium")


def test_grounded_severity_flag_off_leaves_severity_untouched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PENTHOUND_LYMER_GROUNDED_SEVERITY", raising=False)  # default OFF
    info = _normalize(_sensitive_store_data(), None).threats
    hit = next(t for t in info if t.stride == "Information Disclosure")
    assert (hit.impact, hit.llm_impact) == ("medium", None)  # unchanged
    assert hit.severity == "medium"
