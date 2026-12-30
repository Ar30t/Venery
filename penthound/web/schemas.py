from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, Field

from penthound.utils.scan import validate_base_ref


BaseRef = Annotated[str | None, AfterValidator(validate_base_ref)]


class ScanCreateRequest(BaseModel):
    targets: list[str] = Field(..., min_length=1)
    instructions: str | None = None
    scan_mode: Literal["quick", "standard", "deep"] = "deep"
    scope_mode: Literal["auto", "diff", "full"] = "full"
    diff_base: BaseRef = None
    branch: str | None = None
    # Lymer -> Penthound hand-off (P4b): predicted threats this scan is asked to validate.
    # Carried into scan_config so a confirmed finding echoing a seed's stable_id can be
    # stamped with it — correlate() then joins predicted<->confirmed deterministically.
    seed_threats: list[dict[str, Any]] | None = None
    # Route this scan's sandbox egress through a registered connector (cross-account
    # relay). Every target must fall within the connector's allowlisted scope.
    connector_id: str | None = None


class ScanRerunRequest(BaseModel):
    instructions: str | None = None
    scan_mode: Literal["quick", "standard", "deep"] = "deep"


class DiffPreviewRequest(BaseModel):
    repo_url: str = Field(..., min_length=1)
    branch: str | None = None
    diff_base: BaseRef = None


class ScanSummary(BaseModel):
    id: str
    run_name: str
    status: str
    start_time: str | None = None
    end_time: str | None = None
    target_count: int = 0
    finding_count: int = 0


class ScanDetail(ScanSummary):
    scan_config: dict[str, Any] | None = None
    scan_results: dict[str, Any] | None = None
    stats: dict[str, Any] | None = None


class AgentMessageRequest(BaseModel):
    message: str = Field(..., min_length=1)


class ModelInfo(BaseModel):
    """litellm model_info fields used for capability/cost lookups."""

    litellm_provider: str | None = None
    mode: str | None = None
    max_input_tokens: int | None = None
    max_output_tokens: int | None = None
    input_cost_per_token: float | None = None
    output_cost_per_token: float | None = None
    cache_read_input_token_cost: float | None = None
    supports_reasoning: bool | None = None
    supports_function_calling: bool | None = None
    supports_response_schema: bool | None = None
    supports_vision: bool | None = None
    supports_prompt_caching: bool | None = None


class ModelLookupRequest(BaseModel):
    model_id: str = Field(..., min_length=1)


class ModelRegisterRequest(BaseModel):
    model_id: str = Field(..., min_length=1)
    model_info: ModelInfo


class ModelEntry(BaseModel):
    model_id: str
    source: Literal["builtin", "custom"]
    model_info: dict[str, Any]


class ConfigUpdateRequest(BaseModel):
    penthound_llm: str | None = None
    llm_api_key: str | None = None
    llm_api_base: str | None = None
    penthound_llm_input_cost: str | None = None
    penthound_llm_output_cost: str | None = None
    penthound_git_pat: str | None = None
    penthound_defectdojo_enabled: str | None = None
    penthound_defectdojo_url: str | None = None
    penthound_defectdojo_api_key: str | None = None
    penthound_defectdojo_product_id: str | None = None
    penthound_defectdojo_engagement_id: str | None = None
    penthound_defectdojo_test_id: str | None = None
    penthound_defectdojo_close_old_findings: str | None = None
    penthound_defectdojo_minimum_severity: str | None = None
    penthound_defectdojo_redact_poc: str | None = None
    penthound_defectdojo_push_mode: str | None = None
    lymer_defectdojo_enabled: str | None = None
    lymer_defectdojo_product_name: str | None = None
    lymer_defectdojo_engagement_prefix: str | None = None
    lymer_defectdojo_minimum_severity: str | None = None
    lymer_defectdojo_sync_severity: str | None = None
    lymer_defectdojo_verified_on_confirm: str | None = None
    # SSO / OIDC (all non-secret; the bootstrap admin key stays env-only).
    penthound_oidc_issuer: str | None = None
    penthound_oidc_client_id: str | None = None
    penthound_oidc_audience: str | None = None
    penthound_oidc_jwks_url: str | None = None
    penthound_oidc_roles_claim: str | None = None
    penthound_oidc_algorithms: str | None = None
    penthound_oidc_group_roles: str | None = None
    penthound_oidc_default_role: str | None = None
