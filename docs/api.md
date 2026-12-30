# HTTP & WebSocket API

One FastAPI app (`penthound.web.app:app`, title "Venery Security" v0.1.0) exposes the
REST routes below plus one WebSocket.

**Authentication is off until you configure it**; until then every caller is a local
admin. Once an OIDC provider or API key is set, send `Authorization: Bearer <token or
key>` or `X-API-Key: <key>`. Requests without a valid credential get `401`; those
lacking the route's capability get `403`. CORS is permissive (`allow_origins=["*"]`,
`allow_credentials=True`). See
[Operations — Security posture](operations.md#security-posture).

Each router carries its own `/api/...` prefix, so mount order never shadows API paths.
All paths are same-origin (`/api/...`); the SPA is served from the same app, and its
catch-all is registered **last** so it never shadows the API.

## App-level

These are inline endpoints on the app (no router prefix).

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/health` | Liveness; always `{"status":"ok"}`. |
| GET | `/api/health/ready` | Readiness — checks the runtime backend (Docker present / Kubernetes reachable) and that `PENTHOUND_LLM` is set; `503` otherwise. |
| GET | `/api/defectdojo/validate` | Probe DefectDojo connectivity/config. |
| GET | `/api/config` | Effective config; secrets masked as `has_*` booleans. |
| PUT | `/api/config` | Update config env + persist (`ConfigUpdateRequest`); resets the DefectDojo client cache. |
| GET | `/api/models` | List registered LLM models (`ModelEntry[]`). |
| POST | `/api/models/lookup` | Look up model info from the OpenRouter catalog (`ModelLookupRequest`). |
| POST | `/api/models` | Register + persist a custom model (`ModelRegisterRequest`); returns the `ModelEntry`. |
| DELETE | `/api/models/{model_id}` | Delete a custom model (`404` if none registered with that id). |
| GET | `/{full_path}` | SPA fallback (only mounted when `penthound/web/static/` exists); registered last, so unmatched non-API paths fall through to `index.html`. |

`/assets` is a `StaticFiles` mount (a Mount, not a route) for hashed bundles.

## Access — `/api/auth`

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/auth/login` | Public: whether auth is on, plus the OIDC details the sign-in page needs. |
| GET | `/api/auth/me` | The caller's identity, capabilities and visible modules. |
| POST | `/api/auth/ws-ticket` | Mint a single-use ticket (30s) for the scan WebSocket. |
| GET | `/api/auth/capabilities` | Capability catalog (admin). |
| GET | `/api/auth/audit` | Recent audit events (admin). |
| GET / POST | `/api/auth/roles` | List / create roles (admin). |
| PUT / DELETE | `/api/auth/roles/{name}` | Update / delete a custom role (admin). |
| GET / POST | `/api/auth/keys` | List / create API keys (admin). |
| DELETE | `/api/auth/keys/{name}` | Revoke an API key (admin). |

## Connectors — `/api/connectors`

| Method | Path | Purpose |
|--------|------|---------|
| GET / POST | `/api/connectors` | List / create cross-account egress connectors. |
| PUT / DELETE | `/api/connectors/{name}` | Update / delete a connector. |
| POST | `/api/connectors/{name}/register` | Called by the connector agent when it starts. |
| POST | `/api/connectors/{name}/heartbeat` | Called periodically by the connector agent. |

## Penthound scans — `/api/scans`

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/scans` | List all scans (in-memory + on-disk, de-duped). |
| POST | `/api/scans/preview-diff` | Preview diff-scope for a repo (`repo_url`, `branch?`, `diff_base?`). Clones the repo, so it needs `penthound:run`. |
| POST | `/api/scans` | Start a scan (warms the LLM first). Body `ScanCreateRequest`. Returns `{id, run_name, status}`. |
| GET | `/api/scans/{id}` | Scan detail (`scan_config`, `scan_results`, `stats`, lineage); `404` if missing. |
| GET | `/api/scans/{id}/findings` | Vulnerability reports for the scan (includes `proof_status`, `judge_verdict`, `proof_certificate_id`, and capability metadata when present). |
| GET | `/api/scans/{id}/attack-graph` | Proof-backed attack graph: judge-accepted findings as actions with preconditions/effects, capability edges, recorded chains. Empty graph shape for runs without one. |
| GET | `/api/scans/{id}/proofs/{report_id}` | Proof certificate JSON for a finding (`proofs/<report_id>.json`); `404` if absent. |
| POST | `/api/scans/{id}/sync-findings` | [Merge findings](shared-store.md#penthound-sync-findings-are-merged-not-replaced) into the shared store and confirm matching Lymer predictions. Returns `{asset_id, synced, confirmed_threats, reopened, fixed, not_seen}`. |
| GET | `/api/scans/{id}/events` | Persisted events (`{events: [...]}`). |
| GET | `/api/scans/{id}/prior-validations` | Rerun prior findings + their validations; `404` if scan missing. |
| POST | `/api/scans/{id}/rerun` | Rerun a completed scan as a validation run (`201`; `409` if not rerunnable). Body `ScanRerunRequest`. |
| GET | `/api/scans/{id}/agents` | Agent-graph snapshot. |
| POST | `/api/scans/{id}/agents/{agent_id}/messages` | Send a chat message to an agent. |
| POST | `/api/scans/{id}/agents/{agent_id}/stop` | Stop one sub-agent (not the root). |
| POST | `/api/scans/{id}/stop` | Stop the whole scan (`404` if not active). |
| DELETE | `/api/scans/{id}` | Delete a terminal scan and its on-disk artifacts (`409` if active). |
| WS | `/api/scans/{id}/stream` | Live event stream (see below). |

**`ScanCreateRequest`**: `targets: list[str]` (≥1, required), `instructions?`,
`scan_mode` ∈ `quick`/`standard`/`deep` (default `deep`), `scope_mode` ∈
`auto`/`diff`/`full` (default `full`), `diff_base?`, `branch?`.
**`ScanRerunRequest`**: `instructions?`, `scan_mode`.

**Scan status values**: `pending` → `starting` → `running` → terminal
`completed` / `failed` / `stopped`. A scan is "active" (and streams live) while
`pending`/`starting`/`running`.

## Lymer — `/api/threatmodel`

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/api/threatmodel` | STRIDE model from text / GitHub repo / GitHub file / Confluence (`ThreatModelRequest`). Synchronous: blocks until the model is built. |
| POST | `/api/threatmodel/upload` | STRIDE model from a PRD PDF (multipart, ≤ 15 MB). Synchronous. |
| POST | `/api/threatmodel/jobs` | Async: queue a `ThreatModelRequest`; returns `202 {job_id, status}`. |
| POST | `/api/threatmodel/jobs/upload` | Async: queue a PRD PDF (multipart, ≤ 15 MB); returns `202 {job_id, status}`. |
| GET | `/api/threatmodel/jobs` | List jobs (most recent first). |
| GET | `/api/threatmodel/jobs/{job_id}` | Job `{status, stage, label, error, …}`; includes the full `result` once `status=done`. `404` if missing. |
| GET | `/api/threatmodel/asset/{asset_id}/versions` | Version metadata (newest first) for an asset's threat-model history. |
| GET | `/api/threatmodel/asset/{asset_id}/diff` | Diff the two most recent versions; `{available:false}` when there is no prior version. |
| GET | `/api/threatmodel/asset/{asset_id}/export` | Export the asset's latest model as SARIF (default) or CSV (`?format=sarif\|csv`); `404` if none persisted, `400` on an unknown format. |

`ThreatModelRequest`: `mode` ∈ `text`/`github_repo`/`github_file`/`confluence`
(default `text`), `description?`, `url?`, `ref?`, `name?`. The sync routes return a
`ThreatModelResult`; the async routes return a job id to poll. Input validation
(text mode needs `description`, remote modes need `url`) returns `400`; on the sync
routes source/model errors also become `400`, but on the async routes those errors
surface on the job (`status=error`), not as an HTTP error. Results are persisted
best-effort as `source=lymer`, `status=predicted` (persistence never fails the
request/job). Async jobs run in-process and in-memory (lifecycle
`queued → running → done|error`, stages `resolving_source → modeling → persisting`),
capped by `PENTHOUND_LYMER_MAX_JOBS` (default 4) and lost on process restart;
see the async-jobs plan in
[lymer-async-jobs-plan.md](lymer-async-jobs-plan.md).

## Venery platform — `/api`

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/assets` | List assets. |
| GET | `/api/assets/{id}` | Get one asset (`404` if missing). |
| GET | `/api/assets/{id}/findings` | Findings for an asset. |
| DELETE | `/api/assets/{id}` | Delete asset (`404` if missing; cascades to findings). |
| GET | `/api/findings` | List findings; query `source`/`status`/`severity`/`asset_id`. |
| GET | `/api/findings/summary` | Counts by source/status/severity + total. |
| GET | `/api/posture` | `{score, grade, active_findings, by_severity}`. |
| GET | `/api/findings/{id}` | Get one finding (`404` if missing). |
| GET | `/api/findings/{id}/history` | Scan sightings and status changes, oldest first (`404` if missing). |
| POST | `/api/findings` | Create a finding (`FindingCreate`). |
| PATCH | `/api/findings/{id}` | Update a finding's status (`StatusUpdate`; `404` if missing). |
| DELETE | `/api/store` | Wipe all findings + assets (full store reset). Returns `{findings, assets}` counts. |

`GET /api/findings/summary` and `GET /api/posture` are declared before
`GET /api/findings/{id}` so the static paths are not shadowed by the path parameter.
There is no route to create/upsert an asset, no bulk-add-findings endpoint, and no
snapshot-replace (`delete_findings`) endpoint — those store methods are used
internally by the per-module integrations, not exposed here. See
[shared-store.md](shared-store.md) for the `Asset`, `Finding`, and `Posture` shapes
and enums.

## WebSocket — `/api/scans/{id}/stream`

When auth is on, connect with `?ticket=<t>` from `POST /api/auth/ws-ticket`; a missing or
expired ticket, or one without `penthound:read`, closes the socket with code `1008`.

On connect the server accepts the socket and, if the scan exists, sends a
`scan.snapshot`, then:

- **Terminal scans**: replays all persisted events (from `scan_events.jsonl`,
  falling back to telemetry `events.jsonl`), sends a final `scan.history.complete`,
  and closes.
- **Active scans**: subscribes to the in-memory event bus and forwards live events
  until the client disconnects.

Each event is `{type, scan_id, timestamp, actor, payload, status}`. Event types
include:

| Type | Meaning |
|------|---------|
| `run.started` / `run.configured` / `run.completed` / `run.failed` / `run.stopped` | Scan lifecycle. |
| `agent.created` / `agent.status.updated` / `agent.stopped` | Agent-graph changes. |
| `chat.message` | An agent message (role + content). |
| `tool.execution.started` / `tool.execution.updated` | Tool calls and their results. |
| `stream.delta` / `stream.end` | Token-by-token streaming of agent output (throttled). |
| `finding.created` / `finding.reviewed` | A vulnerability report was created / reviewed (or scan-complete). |
| `prior_finding.validated` | A rerun validation result. |

The event bus (`ScanEventBus`, singleton `event_bus`) uses bounded per-subscriber
queues (size 512); under backpressure it drops the **oldest** event for a slow
client.

## In-sandbox tool server (not part of this API)

A separate FastAPI app, `penthound.runtime.tool_server`, runs **inside each scan's
sandbox container** (default ports: tool server 48081, Caido proxy 48080). It is
Bearer-token authenticated and reachable only from within the sandbox runtime, and
exposes its own three routes (`POST /execute`, `POST /register_agent`,
`GET /health`) with no `/api` prefix.

## Run artifacts

See [Operations — Run artifacts](operations.md#run-artifacts-on-disk) for the
on-disk layout that backs `/events`, `/findings`, and the history replay.
