import { getToken, notifyUnauthorized } from "./auth/token";

export type ScanMode = "quick" | "standard" | "deep";
export type ScopeMode = "auto" | "diff" | "full";

// ── Auth / RBAC ────────────────────────────────────────────────────────────
export type OidcMeta = {
  enabled: boolean;
  issuer?: string;
  client_id?: string;
  audience?: string | null;
  roles_claim?: string;
  verification_ready?: boolean;
  authorization_endpoint?: string;
  token_endpoint?: string;
  end_session_endpoint?: string;
};

export type AuthMe = {
  subject: string;
  display_name: string;
  email: string | null;
  roles: string[];
  capabilities: string[];
  visible_modules: string[];
  is_admin: boolean;
  source: "oidc" | "api_key" | "local";
  auth_configured: boolean;
  oidc: OidcMeta;
};

export type LoginMeta = { auth_configured: boolean; oidc: OidcMeta };

export type RbacRole = {
  name: string;
  label: string;
  capabilities: string[];
  description: string;
  builtin: boolean;
};

export type CapabilityDef = {
  id: string;
  module: string;
  action: string;
  label: string;
  description: string;
};
export type CapabilityCatalog = {
  modules: { id: string; label: string }[];
  capabilities: CapabilityDef[];
};

export type ApiKeyMeta = { name: string; role: string; created_at: string };

export type AuditEvent = {
  ts: string;
  actor: { subject: string | null; source: string; roles?: string[]; email?: string | null };
  method: string;
  path: string;
  capability: string | null;
  status: number;
  outcome: "allowed" | "denied" | "error";
  ip: string | null;
  request_id: string;
  user_agent: string | null;
};

export type Connector = {
  name: string;
  label: string;
  scope_cidrs: string[];
  scope_hosts: string[];
  wg_pubkey: string;
  endpoint: string;
  created_by: string;
  created_at: string;
  registered_at: string;
  last_seen: string;
};

export type ScanSummary = {
  id: string;
  run_name: string;
  status: string;
  start_time?: string;
  end_time?: string;
  target_count?: number;
  finding_count?: number;
  error?: string;
  parent_run_id?: string;
  rerun?: boolean;
  prior_finding_count?: number;
  prior_validated_count?: number;
};

export type PriorValidation = {
  prior_finding_id: string;
  status: string;
  validation_notes?: string;
  evidence?: string;
  timestamp?: string;
};

export type ScanDetail = ScanSummary & {
  scan_config?: {
    diff_scope?: {
      active?: boolean;
      mode?: string;
      repos?: Array<Record<string, unknown>>;
      total_analyzable_files?: number;
    };
    parent_run_id?: string;
    rerun?: boolean;
    inherited_memory?: {
      parent_run_id?: string;
      notes_events?: number;
      wiki_files?: string[];
      prior_report_files?: string[];
    };
  };
  stats?: Record<string, unknown>;
  defectdojo_errors?: string[];
  report_preview?: string;
};

export type ThreatModelComponent = {
  name: string;
  kind: string;
  description?: string;
  zone?: string;
};

export type TrustBoundary = {
  name: string;
  description?: string;
};

export type DataFlow = {
  source: string;
  target: string;
  label?: string;
  // Computed server-side (Phase 2): the endpoints' zones and whether the flow
  // crosses a trust boundary (the threat-relevant flows).
  source_zone?: string;
  target_zone?: string;
  crosses_boundary?: boolean;
};

// STRIDE-per-element coverage matrix cell (engine-computed, Phase 2).
export type CoverageCell = {
  component: string;
  stride: string;
  status: "enumerated" | "not_applicable" | "gap";
  note?: string;
};

// Multi-step kill-chain (Phase 5); steps are threat stable_ids.
export type AttackPath = {
  name: string;
  objective?: string;
  steps: string[];
};

export type Threat = {
  // Stable identity across re-models (engine-computed); preferred React key.
  stable_id?: string;
  title: string;
  component: string;
  stride: string;
  description: string;
  attack_scenario?: string;
  likelihood: string;
  impact: string;
  // Computed from likelihood x impact by the engine.
  severity: string;
  // The model's own (advisory) severity guess; not used for ranking.
  llm_severity?: string;
  mitigations: string[];
  // Phase 3: standards references (validated server-side against bundled allowlists).
  cwe?: string[];
  capec?: string[];
  attack?: string[];
  owasp?: string[];
  penthound_testable?: boolean;
  rationale?: string;
};

export type ThreatModelResult = {
  name: string;
  summary: string;
  assumptions?: string[];
  out_of_scope?: string[];
  components: ThreatModelComponent[];
  trust_boundaries: TrustBoundary[];
  data_flows: DataFlow[];
  threats: Threat[];
  coverage?: CoverageCell[];
  model_quality?: Record<string, number>;
  attack_paths?: AttackPath[];
  // Set once persisted; enables version history + re-model diff (Phase 4).
  asset_id?: string;
};

// Re-model diff (Phase 4): what changed since the previous version of a system.
export type DiffThreat = {
  stable_id: string;
  title: string;
  severity: string;
  stride?: string;
  component?: string;
};
export type SeverityChange = {
  stable_id: string;
  title: string;
  from_severity: string;
  to_severity: string;
  direction: "up" | "down";
};
export type ModelDiff = {
  added: DiffThreat[];
  removed: DiffThreat[];
  severity_changed: SeverityChange[];
  unchanged: number;
};
export type ThreatModelDiffResponse = {
  available: boolean;
  from_version?: number;
  to_version?: number;
  diff?: ModelDiff;
};

// Async threat-model job (POST /jobs returns an id; poll GET /jobs/{id}).
export type ThreatModelJobStage =
  | ""
  | "resolving_source"
  | "modeling"
  | "persisting"
  | "done";
export type ThreatModelJobStatus = {
  job_id: string;
  status: "queued" | "running" | "done" | "error";
  stage: ThreatModelJobStage;
  label: string;
  error: string | null;
  // Set once persisted. If null on a done job, the store write failed and the
  // model lives only in server memory (reachable via GET /jobs/{id}).
  asset_id: string | null;
  created_at: string;
  updated_at: string;
  result?: ThreatModelResult;
};

// A durably persisted threat model (survives restarts), for the "recent & saved"
// browser. Summary only — reopen the full model via getPersistedThreatModel().
export type SavedThreatModel = {
  asset_id: string;
  kind: string;
  identifier: string;
  name: string;
  created_at: string;
  last_modeled_at: string;
  versions: number;
  latest_version: number;
  threats: number;
};

// ---- Shared platform store (Assets & Findings) ----
export type Asset = {
  id: string;
  kind: string;
  identifier: string;
  name: string;
  metadata: Record<string, unknown>;
  created_at: string;
  updated_at: string;
};

export type Finding = {
  id: string;
  asset_id: string | null;
  source: string;
  category: string;
  title: string;
  severity: string;
  status: string;
  description: string;
  metadata: Record<string, unknown>;
  created_at: string;
  updated_at: string;
};

export type FindingEvent = {
  at: string;
  event: "seen" | "not_seen" | "status";
  scan_id: string | null;
  detail: string;
};

export type FindingsSummary = {
  source: Record<string, number>;
  status: Record<string, number>;
  severity: Record<string, number>;
  total: { count: number };
};

export type Posture = {
  score: number;
  grade: string;
  active_findings: number;
  by_severity: Record<string, number>;
};

export type ScanEvent = {
  type: string;
  scan_id?: string;
  timestamp?: string;
  actor?: { agent_id?: string; role?: string; tool_name?: string; execution_id?: number };
  payload?: Record<string, unknown>;
  status?: string;
};

function formatApiError(detail: unknown, fallback: string): string {
  if (typeof detail === "string") {
    return detail;
  }
  if (Array.isArray(detail)) {
    return detail
      .map((item) => {
        if (typeof item === "object" && item && "msg" in item) {
          return String((item as { msg?: string }).msg);
        }
        return JSON.stringify(item);
      })
      .join("; ");
  }
  return fallback;
}

const REQUEST_TIMEOUT_MS = 30_000;

// Carries the HTTP status so callers (the auth context especially) can tell a 401
// "you're not logged in" apart from a real server/network error.
export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

/** Bearer header for the stored credential, or `{}` when unauthenticated. */
export function authHeader(): Record<string, string> {
  const token = getToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  // Browser fetch has no default timeout: without this a hung/unreachable backend
  // leaves callers (loading skeletons, gated submit buttons, polls) stuck forever.
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  let res: Response;
  try {
    res = await fetch(path, {
      ...init,
      signal: init?.signal ?? controller.signal,
      headers: {
        "Content-Type": "application/json",
        ...authHeader(),
        ...init?.headers,
      },
    });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") {
      throw new Error(`Request timed out: ${path}`);
    }
    throw e;
  } finally {
    clearTimeout(timer);
  }
  if (!res.ok) {
    // A 401 means the credential is missing/expired — flip the app to login.
    if (res.status === 401) notifyUnauthorized();
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new ApiError(
      res.status,
      formatApiError((err as { detail?: unknown }).detail, res.statusText)
    );
  }
  // Guard the success parse: a 204 or an HTML/empty body (e.g. the SPA fallback
  // answering a mistyped /api path) would otherwise throw an opaque SyntaxError.
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  if (!text) return undefined as T;
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new Error(`Unexpected non-JSON response from ${path}`);
  }
}

export type ModelInfo = {
  litellm_provider?: string | null;
  mode?: string | null;
  max_input_tokens?: number | null;
  max_output_tokens?: number | null;
  input_cost_per_token?: number | null;
  output_cost_per_token?: number | null;
  cache_read_input_token_cost?: number | null;
  supports_reasoning?: boolean | null;
  supports_function_calling?: boolean | null;
  supports_response_schema?: boolean | null;
  supports_vision?: boolean | null;
  supports_prompt_caching?: boolean | null;
};

export type ModelEntry = {
  model_id: string;
  source: "builtin" | "custom";
  model_info: ModelInfo;
};

export type ModelLookupResult = {
  model_id: string;
  // openrouter = auto-filled from the live catalog; registered = already known;
  // manual = unknown model, show a blank editable form.
  source: "openrouter" | "registered" | "manual";
  model_info: ModelInfo;
};

export const api = {
  healthReady: () => request<{ status: string; runtime_backend?: string }>("/api/health/ready"),
  listScans: () => request<ScanSummary[]>("/api/scans"),
  getScan: (id: string) => request<ScanDetail>(`/api/scans/${id}`),
  getFindings: (id: string) => request<Record<string, unknown>[]>(`/api/scans/${id}/findings`),
  getAgents: (id: string) => request<{ agents: Record<string, Record<string, unknown>> }>(
    `/api/scans/${id}/agents`
  ),
  getEvents: (id: string) => request<{ events: ScanEvent[] }>(`/api/scans/${id}/events`),
  getPriorValidations: (id: string) =>
    request<{
      prior_findings: Record<string, unknown>[];
      validations: Record<string, PriorValidation>;
    }>(`/api/scans/${id}/prior-validations`),
  rerunScan: (
    id: string,
    body: { instructions?: string; scan_mode?: ScanMode }
  ) =>
    request<{ id: string; parent_scan_id: string; status: string }>(
      `/api/scans/${id}/rerun`,
      { method: "POST", body: JSON.stringify(body) }
    ),
  previewDiff: (body: { repo_url: string; branch?: string; diff_base?: string }) =>
    request<{ ok: boolean; scope: Record<string, unknown> }>("/api/scans/preview-diff", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  createScan: (body: {
    targets: string[];
    instructions?: string;
    scan_mode: ScanMode;
    scope_mode?: ScopeMode;
    diff_base?: string | null;
    branch?: string;
    // Relay this scan's egress through a registered connector (cross-account).
    connector_id?: string | null;
    // Lymer -> Penthound seed (P4b): predicted threats to validate. A confirmed
    // finding echoing a seed's stable_id gets stamped with it for deterministic correlation.
    seed_threats?: Array<{
      stable_id: string;
      title: string;
      component: string;
      stride: string;
      severity: string;
    }>;
  }) =>
    request<{ id: string; run_name: string; status: string }>("/api/scans", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  syncScanFindings: (id: string) =>
    request<{
      asset_id: string | null;
      synced: number;
      confirmed_threats: number;
      reopened: number;
      fixed: number;
      not_seen: number;
    }>(`/api/scans/${id}/sync-findings`, { method: "POST" }),
  stopScan: (id: string) =>
    request<{ success: boolean }>(`/api/scans/${id}/stop`, { method: "POST" }),
  deleteScan: (id: string) =>
    request<{ success: boolean; scan_id: string }>(`/api/scans/${id}`, { method: "DELETE" }),
  stopAgent: (scanId: string, agentId: string) =>
    request<Record<string, unknown>>(`/api/scans/${scanId}/agents/${agentId}/stop`, {
      method: "POST",
    }),
  sendMessage: (scanId: string, agentId: string, message: string) =>
    request<Record<string, unknown>>(`/api/scans/${scanId}/agents/${agentId}/messages`, {
      method: "POST",
      body: JSON.stringify({ message }),
    }),
  getConfig: () =>
    request<{
      penthound_llm: string | null;
      llm_api_base: string | null;
      has_api_key: boolean;
      penthound_llm_input_cost: string | null;
      penthound_llm_output_cost: string | null;
      has_git_pat: boolean;
      penthound_image: string | null;
      penthound_defectdojo_enabled: string | null;
      penthound_defectdojo_url: string | null;
      has_defectdojo_api_key: boolean;
      penthound_defectdojo_product_id: string | null;
      penthound_defectdojo_engagement_id: string | null;
      penthound_defectdojo_test_id: string | null;
      penthound_defectdojo_close_old_findings: string | null;
      penthound_defectdojo_minimum_severity: string | null;
      penthound_defectdojo_redact_poc: string | null;
      penthound_defectdojo_push_mode: string | null;
      defectdojo_configured: boolean;
      defectdojo_enabled: boolean;
      lymer_defectdojo_enabled: string | null;
      lymer_defectdojo_product_name: string | null;
      lymer_defectdojo_engagement_prefix: string | null;
      lymer_defectdojo_minimum_severity: string | null;
      lymer_defectdojo_sync_severity: string | null;
      lymer_defectdojo_verified_on_confirm: string | null;
      lymer_defectdojo_configured: boolean;
      penthound_oidc_issuer: string | null;
      penthound_oidc_client_id: string | null;
      penthound_oidc_audience: string | null;
      penthound_oidc_jwks_url: string | null;
      penthound_oidc_roles_claim: string | null;
      penthound_oidc_algorithms: string | null;
      penthound_oidc_group_roles: string | null;
      penthound_oidc_default_role: string | null;
      oidc_configured: boolean;
    }>("/api/config"),
  validateDefectdojo: () =>
    request<{
      ok: boolean;
      enabled: boolean;
      configured?: boolean;
      checks: string[];
      errors: string[];
    }>("/api/defectdojo/validate"),
  updateConfig: (body: Record<string, string | undefined>) =>
    request<{ status: string }>("/api/config", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  listModels: () => request<ModelEntry[]>("/api/models"),
  lookupModel: (modelId: string) =>
    request<ModelLookupResult>("/api/models/lookup", {
      method: "POST",
      body: JSON.stringify({ model_id: modelId }),
    }),
  registerModel: (modelId: string, modelInfo: ModelInfo) =>
    request<ModelEntry>("/api/models", {
      method: "POST",
      body: JSON.stringify({ model_id: modelId, model_info: modelInfo }),
    }),
  // model_id contains slashes (openrouter/z-ai/glm-5.2); the backend route uses a
  // :path converter, so pass it through unencoded.
  deleteModel: (modelId: string) =>
    request<{ status: string }>(`/api/models/${modelId}`, { method: "DELETE" }),
  modelThreats: (body: {
    mode: "text" | "github_repo" | "github_file" | "confluence";
    description?: string;
    url?: string;
    ref?: string;
    name?: string;
  }) =>
    request<ThreatModelResult>("/api/threatmodel", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  modelThreatsFromPdf: async (file: File, name?: string) => {
    const form = new FormData();
    form.append("file", file);
    if (name) form.append("name", name);
    const res = await fetch("/api/threatmodel/upload", {
      method: "POST",
      body: form,
      headers: authHeader(),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(formatApiError((err as { detail?: unknown }).detail, res.statusText));
    }
    return res.json() as Promise<ThreatModelResult>;
  },
  // Async job variants: POST returns immediately with a job id; the work runs in
  // the background and the client polls getThreatModelJob() for stage/result.
  submitThreatModelJob: (body: {
    mode: "text" | "github_repo" | "github_file" | "confluence";
    description?: string;
    url?: string;
    ref?: string;
    name?: string;
  }) =>
    request<{ job_id: string; status: string }>("/api/threatmodel/jobs", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  submitThreatModelJobFromPdf: async (file: File, name?: string) => {
    const form = new FormData();
    form.append("file", file);
    if (name) form.append("name", name);
    const res = await fetch("/api/threatmodel/jobs/upload", {
      method: "POST",
      body: form,
      headers: authHeader(),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(formatApiError((err as { detail?: unknown }).detail, res.statusText));
    }
    return res.json() as Promise<{ job_id: string; status: string }>;
  },
  getThreatModelJob: (jobId: string) =>
    request<ThreatModelJobStatus>(`/api/threatmodel/jobs/${encodeURIComponent(jobId)}`),
  // Every job the server still holds (running + finished), for the reattach panel.
  listThreatModelJobs: () =>
    request<ThreatModelJobStatus[]>("/api/threatmodel/jobs"),
  // Durably persisted models — survive restarts, so the UI can reopen past work.
  listThreatModels: () => request<SavedThreatModel[]>("/api/threatmodel/models"),
  getPersistedThreatModel: (assetId: string, version?: number) =>
    request<ThreatModelResult>(
      `/api/threatmodel/asset/${encodeURIComponent(assetId)}` +
        (version != null ? `?version=${version}` : ""),
    ),
  getThreatModelDiff: (assetId: string) =>
    request<ThreatModelDiffResponse>(
      `/api/threatmodel/asset/${encodeURIComponent(assetId)}/diff`,
    ),
  getDefectdojoStatus: () =>
    request<{
      enabled: boolean;
      configured: boolean;
      sync_severity: boolean;
      verified_on_confirm: boolean;
    }>("/api/threatmodel/defectdojo/status"),
  pushThreatModelToDefectdojo: (assetId: string, force = false) =>
    request<{
      status: string;
      pushed: boolean;
      version: number | null;
      link: { test_id: number | null; last_pushed_version: number } | null;
    }>(
      `/api/threatmodel/asset/${encodeURIComponent(assetId)}/push-defectdojo${
        force ? "?force=true" : ""
      }`,
      { method: "POST" },
    ),
  listAssets: () => request<Asset[]>("/api/assets"),
  findingsSummary: () => request<FindingsSummary>("/api/findings/summary"),
  posture: () => request<Posture>("/api/posture"),
  listFindings: (q: { source?: string; status?: string; severity?: string } = {}) => {
    const params = new URLSearchParams();
    if (q.source) params.set("source", q.source);
    if (q.status) params.set("status", q.status);
    if (q.severity) params.set("severity", q.severity);
    const qs = params.toString();
    return request<Finding[]>(`/api/findings${qs ? `?${qs}` : ""}`);
  },
  findingHistory: (id: string) => request<FindingEvent[]>(`/api/findings/${id}/history`),
  updateFindingStatus: (id: string, status: string) =>
    request<Finding>(`/api/findings/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  clearReports: () =>
    request<{ findings: number; assets: number }>("/api/store", {
      method: "DELETE",
    }),
  // ── Auth / RBAC ──
  loginMeta: () => request<LoginMeta>("/api/auth/login"),
  authMe: () => request<AuthMe>("/api/auth/me"),
  wsTicket: () => request<{ ticket: string; expires_in: number }>("/api/auth/ws-ticket", {
    method: "POST",
  }),
  authCapabilities: () => request<CapabilityCatalog>("/api/auth/capabilities"),
  listRoles: () => request<{ roles: RbacRole[] }>("/api/auth/roles"),
  createRole: (body: { name: string; label: string; capabilities: string[]; description?: string }) =>
    request<RbacRole>("/api/auth/roles", { method: "POST", body: JSON.stringify(body) }),
  updateRole: (
    name: string,
    body: { label?: string; capabilities?: string[]; description?: string }
  ) => request<RbacRole>(`/api/auth/roles/${encodeURIComponent(name)}`, {
    method: "PUT",
    body: JSON.stringify(body),
  }),
  deleteRole: (name: string) =>
    request<{ status: string }>(`/api/auth/roles/${encodeURIComponent(name)}`, { method: "DELETE" }),
  listKeys: () => request<{ keys: ApiKeyMeta[] }>("/api/auth/keys"),
  createKey: (body: { name: string; role: string }) =>
    request<ApiKeyMeta & { secret: string }>("/api/auth/keys", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  deleteKey: (name: string) =>
    request<{ status: string }>(`/api/auth/keys/${encodeURIComponent(name)}`, { method: "DELETE" }),
  getAudit: (limit = 100) =>
    request<{ events: AuditEvent[] }>(`/api/auth/audit?limit=${limit}`),

  // ── Connectors (cross-account egress relays) ──
  listConnectors: () => request<{ connectors: Connector[] }>("/api/connectors"),
  createConnector: (body: {
    name: string;
    label: string;
    scope_cidrs?: string[];
    scope_hosts?: string[];
  }) => request<Connector>("/api/connectors", { method: "POST", body: JSON.stringify(body) }),
  deleteConnector: (name: string) =>
    request<{ status: string }>(`/api/connectors/${encodeURIComponent(name)}`, {
      method: "DELETE",
    }),

  // A WebSocket handshake can't carry the auth header, so mint a single-use ticket
  // and pass it as a query param. Harmless when auth is off (the ticket is ignored).
  streamUrl: async (scanId: string): Promise<string> => {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const base = `${proto}//${window.location.host}/api/scans/${scanId}/stream`;
    try {
      const { ticket } = await api.wsTicket();
      return `${base}?ticket=${encodeURIComponent(ticket)}`;
    } catch {
      return base; // auth off (or ticket mint failed) — connect without one
    }
  },
};
