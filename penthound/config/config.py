import contextlib
import json
import os
from pathlib import Path
from typing import Any, ClassVar


PENTHOUND_API_BASE = "https://models.example.invalid/api/v1"


class Config:
    """Configuration Manager for Penthound."""

    # LLM Configuration
    penthound_llm = None
    llm_api_key = None
    llm_api_base = None
    # LLM pricing (USD per 1M tokens). Used to estimate scan cost when the
    # provider / LiteLLM doesn't return a cost for the configured model id.
    penthound_llm_input_cost = None
    penthound_llm_output_cost = None
    openai_api_base = None
    litellm_base_url = None
    ollama_api_base = None
    # Reasoning effort for reasoning-capable models. Standard levels: minimal, low,
    # medium, high. "max" is opt-in and sent as a raw request-body field — providers
    # that support it honor it, others reject the request. See LLM._build_completion_args.
    penthound_reasoning_effort = "high"
    penthound_llm_max_retries = "5"
    penthound_memory_compressor_timeout = None
    llm_timeout = "300"
    # Native tool calling: pass structured tools= to litellm and consume message.tool_calls
    # instead of the text tool-call protocol. Auto-detected from the model's function-calling
    # capability by default (None = auto). Set to true/false as an explicit OVERRIDE to force
    # it on/off for a model. See docs/penthound-native-tool-calling-plan.md.
    penthound_native_tool_calling = None
    _LLM_CANONICAL_NAMES = (
        "penthound_llm",
        "llm_api_key",
        "llm_api_base",
        "openai_api_base",
        "litellm_base_url",
        "ollama_api_base",
        "penthound_reasoning_effort",
        "penthound_llm_max_retries",
        "penthound_memory_compressor_timeout",
        "llm_timeout",
    )

    # Auth / RBAC (control-plane access). All optional — when unset, the web API is
    # open (optional-until-configured). Setting an OIDC issuer or an admin API key
    # turns enforcement on. OIDC token *verification* lands in Phase 2.
    penthound_oidc_issuer = None
    penthound_oidc_client_id = None
    penthound_oidc_audience = None
    penthound_oidc_jwks_url = None
    penthound_oidc_roles_claim = None  # JWT claim holding the user's groups (default: "groups")
    penthound_oidc_algorithms = None  # allowed JWT algs, comma-separated (default: RS256)
    # Group→role mapping as JSON, e.g. {"secops-admins": "admin", "devs": "operator"}.
    penthound_oidc_group_roles = None
    # Role granted to any authenticated user even without a matching group (e.g. "viewer").
    penthound_oidc_default_role = None
    # Bootstrap admin key (Bearer/X-API-Key) so the first admin can sign in and
    # create roles/keys. Prefer creating scoped keys in the UI over using this.
    penthound_admin_api_key = None
    # Security audit trail (JSON to the penthound.audit logger). Unset → on once auth is
    # configured; set 1/0 to force on/off.
    penthound_audit_enabled = None

    # Connectors — cross-account egress relays. The WireGuard hub connectors dial into
    # (public endpoint + the hub's WG public key). Only needed to run connectors.
    penthound_connector_hub_endpoint = None  # e.g. "connectors.venery.example:51820"
    penthound_connector_hub_pubkey = None  # the A-side hub's WireGuard public key

    # Tool & Feature Configuration
    perplexity_api_key = None
    penthound_git_pat = None
    # Hosts the PAT may be sent to (https only). They may also resolve to private
    # addresses, so list a self-hosted GitLab / GitHub Enterprise here.
    penthound_git_hosts = "github.com,gitlab.com"
    # Local directory targets are off unless set; then only paths under it are allowed.
    penthound_local_code_root = None
    penthound_disable_browser = "false"
    penthound_poc_verify_timeout = "120"

    # Lymer — Confluence PRD ingestion (optional)
    penthound_confluence_base_url = None
    penthound_confluence_email = None
    penthound_confluence_api_token = None

    # Lymer — runtime knobs
    penthound_lymer_redact = "true"  # scrub secrets from source text before the LLM
    penthound_lymer_max_jobs = "4"  # max concurrent async threat-model jobs
    penthound_lymer_job_timeout = "600"  # secs before a stuck job is failed, not left RUNNING
    penthound_lymer_code_cache = "true"  # cache repo code-context by tree SHA
    penthound_lymer_critique_pass = "false"  # noqa: S105 - flag, not a secret; gap-fill 2nd pass (P1)
    penthound_lymer_critique_max_gaps = "25"  # cap coverage-gap cells fed to critique
    penthound_lymer_grounded_severity = "false"  # consequence-class impact grounding (P2)
    penthound_lymer_model_na_cap = "0.2"  # warn if model-declared N/A exceeds this share
    penthound_lymer_staged_pipeline = "false"  # decompose -> per-boundary enumerate fan-out (P3)
    penthound_lymer_enumerate_parallelism = "4"  # GLOBAL cap on concurrent enumerate calls
    penthound_lymer_injection_delimit = "false"  # <UNTRUSTED_SOURCE> delimiting (P4)
    penthound_lymer_drop_ungrounded_evidence = "false"  # drop unverified evidence? (P5)
    penthound_lymer_reconcile = "true"  # verifier reconciles new vs prior register (P6)
    penthound_lymer_reconcile_drop_invalid = "false"  # drop verifier-disputed vs keep+flag

    # Runtime Configuration
    penthound_image = "penthound-sandbox:0.1.0"
    penthound_runtime_backend = "docker"
    penthound_sandbox_execution_timeout = "120"
    penthound_sandbox_connect_timeout = "10"

    # Kubernetes runtime (when PENTHOUND_RUNTIME_BACKEND=kubernetes)
    penthound_k8s_namespace = None
    penthound_k8s_host_gateway = "host.docker.internal"
    penthound_k8s_host_gateway_ip = None
    penthound_k8s_sandbox_service_account = None
    penthound_k8s_pod_termination_grace = "30"
    # Optional nodeSelector for sandbox pods, as "key=value" (comma-separated for
    # multiple). Pins per-scan sandbox pods to specific nodes, e.g. a dev node group.
    penthound_k8s_node_selector = None

    # DefectDojo integration
    penthound_defectdojo_enabled = "0"
    penthound_defectdojo_url = None
    penthound_defectdojo_api_key = None
    penthound_defectdojo_product_id = None
    penthound_defectdojo_engagement_id = None
    penthound_defectdojo_test_id = None
    penthound_defectdojo_close_old_findings = "false"
    penthound_defectdojo_minimum_severity = None
    penthound_defectdojo_redact_poc = "0"
    penthound_defectdojo_push_mode = "both"

    # Lymer -> DefectDojo (reuses penthound_defectdojo_url/_api_key — one Dojo instance).
    # Pushes the living threat register as Generic Findings Import (type:Lymer),
    # reimported per model version keyed on stable_id. Topology: one fixed Product, one
    # Engagement per asset, one long-lived Test per asset. Flag-gated OFF by default.
    lymer_defectdojo_enabled = "0"
    lymer_defectdojo_product_name = "Threat Models"  # fixed product (all assets)
    lymer_defectdojo_product_type = "Threat Models"  # product type (auto-created)
    lymer_defectdojo_engagement_prefix = "Lymer"  # engagement = "{prefix}: {asset}"
    lymer_defectdojo_test_title = "Lymer"
    lymer_defectdojo_minimum_severity = "Info"
    lymer_defectdojo_mass_closure_ratio = "0.5"  # skip auto-push if register shrank past this
    lymer_defectdojo_ui_base = None  # optional base URL for deep-link references
    # P2 (not yet wired): analyst reconciliation back-channel.
    lymer_defectdojo_sync_severity = "1"  # PATCH severity drift iff analyst untouched
    lymer_defectdojo_sync_text = "0"  # canonical prose lives in Venery
    lymer_defectdojo_verified_on_confirm = "1"  # Penthound confirm -> Dojo verified=true

    # Telemetry
    penthound_telemetry = "0"
    penthound_otel_telemetry = None
    penthound_posthog_telemetry = None
    penthound_posthog_api_key = None  # your PostHog project key; unset = never sends
    traceloop_base_url = None
    traceloop_api_key = None
    traceloop_headers = None

    # Config file override (set via --config CLI arg)
    _config_file_override: Path | None = None

    # Tracks env vars set by the initial default-config load so they can be
    # cleared when a --config override is later applied (avoids leakage).
    _applied_from_default: ClassVar[dict[str, str]] = {}

    @classmethod
    def _tracked_names(cls) -> list[str]:
        return [
            k
            for k, v in vars(cls).items()
            if not k.startswith("_") and k[0].islower() and (v is None or isinstance(v, str))
        ]

    @classmethod
    def tracked_vars(cls) -> list[str]:
        return [name.upper() for name in cls._tracked_names()]

    @classmethod
    def _llm_env_vars(cls) -> set[str]:
        return {name.upper() for name in cls._LLM_CANONICAL_NAMES}

    @classmethod
    def _llm_env_changed(cls, saved_env: dict[str, Any]) -> bool:
        for var_name in cls._llm_env_vars():
            current = os.getenv(var_name)
            if current is None:
                continue
            if saved_env.get(var_name) != current:
                return True
        return False

    @classmethod
    def get(cls, name: str) -> str | None:
        env_name = name.upper()
        default = getattr(cls, name, None)
        return os.getenv(env_name, default)

    @classmethod
    def config_dir(cls) -> Path:
        return Path.home() / ".penthound"

    @classmethod
    def config_file(cls) -> Path:
        if cls._config_file_override is not None:
            return cls._config_file_override
        return cls.config_dir() / "cli-config.json"

    @classmethod
    def load(cls) -> dict[str, Any]:
        path = cls.config_file()
        if not path.exists():
            return {}
        try:
            with path.open("r", encoding="utf-8") as f:
                data: dict[str, Any] = json.load(f)
                return data
        except (json.JSONDecodeError, OSError):
            return {}

    @classmethod
    def save(cls, config: dict[str, Any]) -> bool:
        try:
            cls.config_dir().mkdir(parents=True, exist_ok=True)
            config_path = cls.config_dir() / "cli-config.json"
            with config_path.open("w", encoding="utf-8") as f:
                json.dump(config, f, indent=2)
        except OSError:
            return False
        with contextlib.suppress(OSError):
            config_path.chmod(0o600)  # may fail on Windows
        return True

    @classmethod
    def apply_saved(cls, force: bool = False) -> dict[str, str]:
        saved = cls.load()
        env_vars = saved.get("env", {})
        if not isinstance(env_vars, dict):
            env_vars = {}
        cleared_vars = {
            var_name
            for var_name in cls.tracked_vars()
            if var_name in os.environ and os.environ.get(var_name) == ""
        }
        if cleared_vars:
            for var_name in cleared_vars:
                env_vars.pop(var_name, None)
            if cls._config_file_override is None:
                cls.save({"env": env_vars})
        if cls._llm_env_changed(env_vars):
            for var_name in cls._llm_env_vars():
                env_vars.pop(var_name, None)
            if cls._config_file_override is None:
                cls.save({"env": env_vars})
        applied = {}

        for var_name, var_value in env_vars.items():
            if var_name in cls.tracked_vars() and (force or var_name not in os.environ):
                os.environ[var_name] = var_value
                applied[var_name] = var_value

        # Record what was applied from the default config so it can be cleared
        # if a --config override is later provided (prevents leakage).
        if cls._config_file_override is None and not force:
            cls._applied_from_default = applied

        return applied

    @classmethod
    def capture_current(cls) -> dict[str, Any]:
        env_vars = {}
        for var_name in cls.tracked_vars():
            value = os.getenv(var_name)
            if value:
                env_vars[var_name] = value
        return {"env": env_vars}

    @classmethod
    def save_current(cls) -> bool:
        existing = cls.load().get("env", {})
        merged = dict(existing)

        for var_name in cls.tracked_vars():
            value = os.getenv(var_name)
            if value is None:
                pass
            elif value == "":
                merged.pop(var_name, None)
            else:
                merged[var_name] = value

        return cls.save({"env": merged})


def apply_saved_config(force: bool = False) -> dict[str, str]:
    return Config.apply_saved(force=force)


def save_current_config() -> bool:
    return Config.save_current()


def apply_config_override(config_path: str) -> None:
    from penthound.utils.scan import validate_config_file

    for var_name in Config._applied_from_default:
        os.environ.pop(var_name, None)
    Config._applied_from_default = {}
    Config._config_file_override = validate_config_file(config_path)
    apply_saved_config(force=True)


def resolve_llm_config() -> tuple[str | None, str | None, str | None]:
    """Resolve LLM model, api_key, and api_base based on PENTHOUND_LLM prefix.

    Returns:
        tuple: (model_name, api_key, api_base)
        - model_name: Original model name (penthound/ prefix preserved for display)
        - api_key: LLM API key
        - api_base: API base URL (auto-set to PENTHOUND_API_BASE for penthound/ models)
    """
    model = Config.get("penthound_llm")
    if not model:
        return None, None, None

    api_key = Config.get("llm_api_key")

    if model.startswith("penthound/"):
        api_base: str | None = PENTHOUND_API_BASE
    else:
        api_base = (
            Config.get("llm_api_base")
            or Config.get("openai_api_base")
            or Config.get("litellm_base_url")
            or Config.get("ollama_api_base")
        )

    return model, api_key, api_base
