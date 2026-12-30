from typing import Any

from penthound.config import Config
from penthound.config.config import resolve_llm_config
from penthound.llm.utils import resolve_penthound_model


class LLMConfig:
    def __init__(
        self,
        model_name: str | None = None,
        enable_prompt_caching: bool = True,
        skills: list[str] | None = None,
        timeout: int | None = None,
        scan_mode: str = "deep",
        is_whitebox: bool = False,
        interactive: bool = False,
        reasoning_effort: str | None = None,
        system_prompt_context: dict[str, Any] | None = None,
    ):
        resolved_model, self.api_key, self.api_base = resolve_llm_config()
        self.model_name = model_name or resolved_model

        if not self.model_name:
            raise ValueError("PENTHOUND_LLM environment variable must be set and not empty")

        api_model, canonical = resolve_penthound_model(self.model_name)
        self.litellm_model: str = api_model or self.model_name
        self.canonical_model: str = canonical or self.model_name

        self.enable_prompt_caching = enable_prompt_caching
        self.skills = skills or []

        self.timeout = timeout or int(Config.get("llm_timeout") or "300")

        self.scan_mode = scan_mode if scan_mode in ["quick", "standard", "deep"] else "deep"
        self.is_whitebox = is_whitebox
        self.interactive = interactive
        self.reasoning_effort = reasoning_effort
        self.system_prompt_context = system_prompt_context or {}

        # Native tool calling is auto-detected from the model's function-calling capability
        # (resolved in LLM, which has the litellm probe). PENTHOUND_NATIVE_TOOL_CALLING is a
        # tri-state OVERRIDE: unset → auto; true/1/yes/on → force on; false/0/no/off → force
        # off. None means "no override, decide by capability".
        self.native_tool_calling_override = _parse_tristate(
            Config.get("penthound_native_tool_calling")
        )


def _parse_tristate(value: str | None) -> bool | None:
    if value is None:
        return None
    v = value.strip().lower()
    if v == "":
        return None
    if v in ("1", "true", "yes", "on"):
        return True
    if v in ("0", "false", "no", "off"):
        return False
    return None
