"""Tests for Lymer secret redaction and its wiring into the engine."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from lymer import engine
from lymer.engine import _redaction_enabled, model_threats
from lymer.redaction import redact_secrets


if TYPE_CHECKING:
    import pytest


# --------------------------------------------------------------------------- #
# Standalone token formats
# --------------------------------------------------------------------------- #
def test_redacts_aws_access_key() -> None:
    out, n = redact_secrets("creds: AKIAIOSFODNN7EXAMPLE end")
    assert n == 1
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "[REDACTED-AWS-KEY]" in out


def test_redacts_jwt() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123DEF456ghi"
    out, n = redact_secrets(f"token={jwt}")
    assert n == 1
    assert jwt not in out


def test_redacts_private_key_block() -> None:
    text = (
        "key:\n-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIBOgIBAAJBAKjabc\nzzz\n-----END RSA PRIVATE KEY-----\nrest"
    )
    out, n = redact_secrets(text)
    assert n == 1
    assert "MIIBOgIBAAJBAKjabc" not in out
    assert "[REDACTED-PRIVATE-KEY]" in out
    assert out.endswith("rest")  # surrounding text preserved


def test_redacts_provider_tokens() -> None:
    gh = "ghp_" + "a" * 36
    slack = "xoxb-123456789012-abcdefghij"
    google = "AIza" + "b" * 35  # Google keys are AIza + exactly 35 chars
    stripe = "sk_live_" + "c" * 24
    out, n = redact_secrets(f"gh={gh} slack={slack} g={google} stripe={stripe}")
    assert n == 4
    assert "ghp_" not in out
    assert "xoxb-" not in out
    assert "AIza" not in out
    assert "sk_live_" not in out


# --------------------------------------------------------------------------- #
# Structured / contextual secrets (structure preserved)
# --------------------------------------------------------------------------- #
def test_redacts_connection_string_password_only() -> None:
    out, n = redact_secrets("db: postgres://app:s3cr3tpw@db.internal:5432/prod")
    assert n == 1
    assert "s3cr3tpw" not in out
    assert "postgres://app:[REDACTED]@" in out  # scheme + user kept
    assert "db.internal:5432/prod" in out  # host/db kept


def test_redacts_bearer_token_keeping_scheme() -> None:
    out, n = redact_secrets("Authorization: Bearer abcDEF123456ghiJKL789")
    assert n == 1
    assert "abcDEF123456ghiJKL789" not in out
    assert "Bearer [REDACTED]" in out


def test_redacts_sensitive_assignments() -> None:
    env_out, env_n = redact_secrets("API_KEY=abc123def456ghi")
    assert env_n == 1
    assert env_out == "API_KEY=[REDACTED]"

    yaml_out, yaml_n = redact_secrets("client_secret: my-super-value")
    assert yaml_n == 1
    assert yaml_out == "client_secret: [REDACTED]"

    json_out, json_n = redact_secrets('{"access_token": "abc123"}')
    assert json_n == 1
    assert "abc123" not in json_out
    assert '"access_token": "[REDACTED]"' in json_out


def test_counts_all_secrets_across_a_document() -> None:
    text = (
        "AWS=AKIAIOSFODNN7EXAMPLE\n"
        "password: hunter2value\n"
        "url=mysql://root:rootpw@localhost:3306/app\n"
    )
    _, n = redact_secrets(text)
    assert n == 3


# --------------------------------------------------------------------------- #
# Conservatism: no false positives on ordinary prose / config
# --------------------------------------------------------------------------- #
def test_leaves_ordinary_prose_untouched() -> None:
    text = (
        "The service uses a PostgreSQL database behind an API gateway. "
        "Operators rotate the API key quarterly and review access controls. "
        "Architecture docs live at https://example.com/docs/architecture."
    )
    out, n = redact_secrets(text)
    assert n == 0
    assert out == text


def test_plain_urls_and_host_ports_are_not_credentials() -> None:
    for text in (
        "https://api.example.com/v1/users",
        "redis://cache.svc:6379",
        "http://localhost:8080/health",
    ):
        out, n = redact_secrets(text)
        assert n == 0, text
        assert out == text


def test_empty_input() -> None:
    assert redact_secrets("") == ("", 0)


# --------------------------------------------------------------------------- #
# Engine toggle + wiring
# --------------------------------------------------------------------------- #
def test_redaction_enabled_default_and_toggle(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PENTHOUND_LYMER_REDACT", raising=False)
    assert _redaction_enabled() is True
    monkeypatch.setenv("PENTHOUND_LYMER_REDACT", "false")
    assert _redaction_enabled() is False
    monkeypatch.setenv("PENTHOUND_LYMER_REDACT", "1")
    assert _redaction_enabled() is True


async def test_model_threats_scrubs_secret_before_llm(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PENTHOUND_LLM", "gpt-4o-mini")
    monkeypatch.delenv("PENTHOUND_LYMER_REDACT", raising=False)

    captured: dict[str, Any] = {}

    class _Resp:
        def __init__(self, content: str) -> None:
            message = type("M", (), {"content": content})()
            self.choices = [type("C", (), {"message": message})()]

    async def fake_acompletion(**kwargs: Any) -> _Resp:
        captured["messages"] = kwargs["messages"]
        return _Resp('{"name": "x", "summary": "s", "threats": []}')

    monkeypatch.setattr(engine.litellm, "acompletion", fake_acompletion)

    aws_key = "AKIAIOSFODNN7EXAMPLE"
    await model_threats(f"Our system uses AWS with key {aws_key}.", "Sys", "description")

    user_msg = captured["messages"][-1]["content"]
    assert aws_key not in user_msg
    assert "[REDACTED-AWS-KEY]" in user_msg
