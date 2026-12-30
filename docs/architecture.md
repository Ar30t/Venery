# Architecture

Venery Security is **one FastAPI process** that serves a React SPA and mounts
several modules. The modules are independent in what they do, but they converge on
two shared things: a SQLite **Asset/Finding store** and a **posture score**.

```mermaid
flowchart TB
  subgraph browser [Browser]
    UI[React SPA - Venery shell]
  end

  subgraph app [FastAPI process - penthound-web]
    direction TB
    R[Routers]
    SM[ScanManager + EventBus]
    TR[Tracer]
    subgraph mods [Module routers]
      PW[Penthound /api/scans]
      OT[Lymer /api/threatmodel]
      PL[Platform /api findings+posture]
    end
    STORE[(venery SQLite store)]
  end

  subgraph runtime [Per-scan sandbox]
    SB[Kali container or K8s pod]
    TS[Tool server :48081]
    CA[Caido proxy :48080]
  end

  subgraph ext [External systems - optional]
    LLM[LLM via LiteLLM]
    DD[DefectDojo]
  end

  UI -->|REST + WebSocket| R
  R --> mods
  PW --> SM --> TR
  TR -->|events| SM
  SM -->|WebSocket| UI
  PW --> SB
  SB --> TS
  SB --> CA
  PW --> LLM
  OT --> LLM
  TR --> DD
  OT --> STORE
  PW --> STORE
  PL --> STORE
```

## The process

`penthound-web` starts uvicorn on `penthound.web.app:app` (`app = create_app()` at the
bottom of `penthound/web/app.py`; the app reports title `Venery Security`, version `0.1.0`).

- At **import time** (before `create_app()`), `apply_saved_config()` re-applies
  persisted config from `~/.penthound/cli-config.json` into the environment (real OS
  env vars still win).

`create_app()` then:

- Adds CORS middleware (`allow_origins=["*"]`, `allow_credentials=True`,
  all methods/headers). (Wildcard origin plus credentials is a
  permissive/contradictory combo.)
- Adds an audit middleware that records state-changing requests and denials.
- Registers a **lifespan** hook that binds the scan event bus to the serving loop and,
  for scans orphaned by a restart, resumes them from their checkpoint if the sandbox is
  still running or marks them failed.
- Guards every module route with `enforce`, which maps each route to a required
  capability (`penthound/web/auth/enforcement.py`). Until an OIDC provider or API key is
  configured, every caller resolves to a local admin.
- Mounts the routers, including `auth` (`/api/auth`), `scans` (`/api/scans`),
  `connectors` (`/api/connectors`), `threatmodel`
  (`/api/threatmodel`), and the venery `platform` router (`/api`). Each router
  carries its own `/api/...` prefix, so mount order causes no path shadowing among
  them.
- Exposes inline (no router): `/api/health`, `/api/health/ready`,
  `/api/config` (GET/PUT), and `/api/defectdojo/validate`.
- Serves the built SPA from `penthound/web/static/` **only if that directory exists**
  (mounting hashed bundles at `/assets` and a catch-all `GET /{full_path:path}`
  that returns a real file if present else `index.html` with no-cache headers),
  registered **last** — after every router and inline endpoint — so it never
  shadows `/api/*`.

See the full route list in [api.md](api.md).

## Layers

| Layer | Package / path | Responsibility |
|-------|----------------|----------------|
| **Web UI** | `web/` (built into `penthound/web/static/`) | React 19 + Vite SPA; module shell, dashboards, live scan view, Reports, Settings. |
| **API + orchestration** | `penthound/web/` | FastAPI app, scan REST + WebSocket, `ScanManager`, `EventBus`, on-disk run loader. |
| **Pentest engine** | `penthound/agents/`, `penthound/llm/`, `penthound/tools/`, `penthound/runtime/`, `penthound/skills/` | The agent loop, LLM streaming/tool parsing, the tool catalog, the sandbox lifecycle + in-container tool server, and the markdown skill playbooks. |
| **Telemetry** | `penthound/telemetry/` | `Tracer` per run; `events.jsonl`/`scan_events.jsonl`; optional PostHog / OTLP. |
| **DefectDojo** | `penthound/integrations/defectdojo/` | Optional export of validated Penthound findings. |
| **Threat modeling** | `lymer/` | LLM STRIDE modeling from text/repo/PRD. |
| **Shared core** | `venery/` | `Asset`/`Finding` model, SQLite store, posture, correlation, platform API. |
| **Config** | `penthound/config/` | `Config` class + `~/.penthound/cli-config.json`. |

## The shared core (`venery/`)

Every module that produces durable findings writes them to the same SQLite store
(`VENERY_DB_PATH` or `~/.penthound/venery.db`) as `Finding` rows attached to
`Asset` rows. The store is a thin per-operation-connection layer safe to call from
FastAPI's threadpool. Details: [shared-store.md](shared-store.md).

- **Posture** (`venery/posture.py`): one 0–100 score over all active findings,
  penalized by severity and status, mapped through exponential decay to a grade
  A–F.
- **Correlation** (`venery/correlate.py`): a two-tier match between confirmed
  Penthound findings and predicted Lymer findings — deterministic on
  `stable_id` (else a `CWE|endpoint` derived from metadata), then a keyword
  fallback — used to promote predictions to `confirmed` when Penthound findings are
  synced.

**Source → status convention:**

| Module | `source` | Initial `status` |
|--------|----------|------------------|
| Lymer | `lymer` | `predicted` |
| Penthound (synced) | `penthound` | `confirmed` |
| Manual (`POST /api/findings`) | `manual` | `open` |

The `Source` enum also defines `dlp`, `aigateway`, and `cspm`, but no current code
persists findings under those sources. `hardlimits`, `identitystripper`, `caught4k`,
and `domainguard` remain only so findings stored by those since-removed modules still
load.

## How a Penthound scan flows

```mermaid
sequenceDiagram
  participant UI as React
  participant API as scans router
  participant SM as ScanManager
  participant TH as Scan thread
  participant AG as PenthoundAgent
  participant SB as Sandbox
  participant TR as Tracer
  participant EB as EventBus

  UI->>API: POST /api/scans
  API->>SM: warm_up_llm() then start_scan()
  SM->>SM: infer targets, clone repos, build scan_config + LLMConfig
  SM->>TR: create Tracer(run_name), wire event_callback
  SM->>TH: spawn daemon thread (one per scan)
  TH->>AG: PenthoundAgent.execute_scan(scan_config)
  AG->>SB: create sandbox (Docker/K8s), tool calls over tool server
  AG->>TR: chat / tool / finding events
  TR->>EB: publish web events
  EB-->>UI: WebSocket /api/scans/{id}/stream
  AG->>TR: finish_scan -> save_run_data
  TH->>TR: DefectDojo batch import (if enabled)
```

Key points (see [penthound.md](penthound.md) for detail):

- **One sandbox per scan**, keyed by `scan_id`. All agents in a scan share its
  `/workspace`, terminal, browser, and proxy history.
- **One agent graph per scan** (`ScanGraph`, guarded by an `RLock`); the root
  `PenthoundAgent` can delegate to sub-agents that run in daemon threads.
- **State is in-process and on-disk.** Active scans live in `ScanManager._scans`
  (in memory) plus per-run files under `penthound_runs/<run>/`. There is no shared
  database for scans; a completed scan is re-read from disk by the run loader.
- **Findings → DefectDojo** automatically (if enabled) during the scan; findings →
  the **venery store** only when you call `POST /api/scans/{id}/sync-findings`,
  which also correlates them against Lymer predictions.

## How Lymer flows

Request/response over its own router (plus an async job queue) — no agent loop, no
sandbox. It calls the LLM directly (`litellm.acompletion`) to produce a STRIDE model and
persists a fresh snapshot of findings, best-effort:

```mermaid
flowchart LR
  REQ[HTTP request] --> MOD[Lymer router]
  MOD --> EXT[LLM]
  EXT --> MOD
  MOD -->|upsert asset| STORE[(store)]
  MOD -->|delete_findings source=...| STORE
  MOD -->|re-add findings| STORE
```

## Configuration & persistence

- **Environment variables** are the primary source (see
  [configuration.md](configuration.md)).
- **`~/.penthound/cli-config.json`** holds settings saved from the UI; it is re-applied
  into the environment at startup (`chmod 0600`).
- **`PUT /api/config`** updates the live environment and persists it; secrets are
  never returned, only `has_*` booleans.
- **SQLite store** at `VENERY_DB_PATH` / `~/.penthound/venery.db`.
- **Run artifacts** under `penthound_runs/<run>/` (relative to `PENTHOUND_DATA_DIR` if
  set).

## What is single-node today

The design assumes one process / one node:

- `ScanManager._scans` and the `EventBus` queues are in-memory; a scan started on
  one replica is invisible to another, and its WebSocket stream only works on the
  owning replica.
- Run artifacts live on the local filesystem (a single PVC in Kubernetes).
- The SQLite store is a single file.

Running multiple replicas behind a load balancer is **not** supported without
sticky sessions and shared storage. See [Roadmap](roadmap.md).
