# Lymer — Async Job Model (Plan, awaiting approval)

**Status:** proposed · **Owner:** TBD · **Tracking:** roadmap item #3

This is a plan for review, not yet implemented. It changes the Lymer API
contract and touches the frontend, so it needs sign-off before code.

## Problem

`POST /api/threatmodel` does all of its work inside one HTTP request
([lymer/api.py](../lymer/api.py)): it resolves the source (which for
`github_repo` can be several seconds of fetching even after parallelization),
then makes a 10–60s+ LLM call, then persists. A single request held open that
long is fragile in production:

- Reverse proxies, load balancers, and browsers commonly time out at 30–60s.
- A redeploy or crash mid-request silently loses the work.
- There is no progress feedback — the user stares at a spinner.
- Each request occupies a worker for its full duration, capping throughput.

## Goals

- `POST` returns immediately with a job id; modeling runs in the background.
- Clients poll (or stream) for status and retrieve the result when ready.
- Bounded concurrency so a burst of requests can't blow up LLM cost.
- Stay consistent with the existing long-running flow (`ScanManager`).

## Non-goals (this iteration)

- Horizontal scale / multi-process workers (single-process is fine for now).
- A durable external queue (Celery/RQ/SQS) — see "Durability" for the P1 path.
- Changing the threat-modeling logic itself (engine stays as-is).

## Precedent to mirror

The platform already runs long work asynchronously via
[`ScanManager`](../penthound/web/services/scan_manager.py): an in-memory
`dict[str, ScanRecord]` guarded by a `threading.Lock`, work on a background
thread, status lifecycle on the record, and an event stream. The scans API
([penthound/web/api/scans.py](../penthound/web/api/scans.py)) exposes
`POST ""` → `{id, status}`, `GET /{id}` → detail/status, and
`GET /{id}/events`. **We should follow this exact shape** rather than invent a
new one.

## Design

### 1. `ThreatModelJobManager` (new, mirrors `ScanManager`)

```python
@dataclass
class ThreatModelJob:
    job_id: str
    status: str          # queued | running | done | error
    stage: str           # resolving_source | redacting | modeling | persisting | ""
    request: ThreatModelRequest
    result: ThreatModelResult | None = None
    error: str | None = None
    created_at: str = ...
    updated_at: str = ...

class ThreatModelJobManager:
    def __init__(self) -> None:
        self._jobs: dict[str, ThreatModelJob] = {}
        self._lock = threading.Lock()
        self._sem = asyncio.Semaphore(MAX_CONCURRENT_JOBS)  # bound LLM cost

    def submit(self, body: ThreatModelRequest) -> ThreatModelJob   # create + schedule, return queued job
    def get(self, job_id: str) -> ThreatModelJob | None
    def list(self) -> list[ThreatModelJob]
```

Execution: schedule the existing async pipeline (`_resolve_source` →
`model_threats` → `_persist`) as an `asyncio` task on the running event loop
(FastAPI already runs one), updating `stage`/`status` as it advances. We use a
task rather than `ScanManager`'s OS thread because this work is already
`async`/awaitable — no need for a thread. A semaphore caps in-flight jobs.

### 2. API (additive — does not break today's clients)

| Method & path | Behavior |
|---|---|
| `POST /api/threatmodel/jobs` | Validate, `submit()`, return `202 {job_id, status: "queued"}` |
| `POST /api/threatmodel/jobs/upload` | Same for the PDF-upload path |
| `GET /api/threatmodel/jobs/{id}` | `{status, stage, result?, error?}` |
| `GET /api/threatmodel/jobs/{id}/events` | (optional) SSE stream of stage transitions |
| `POST /api/threatmodel` | **unchanged** for now — keep synchronous |

Keeping the old synchronous route lets us ship the backend and migrate the
frontend independently (no flag day). Once the UI uses the job endpoints, the
old route becomes a thin wrapper that submits a job and long-polls, then is
deprecated and removed.

### 3. Persistence / durability

- **P0 (this iteration):** jobs live in the in-memory dict, exactly like active
  scans. The *result* is already durably persisted to the venery store via the
  existing `_persist` ([api.py](../lymer/api.py)), so a completed model
  survives even if the job record is later evicted. A process restart loses
  *in-flight* jobs (acceptable short-term; same as scans today).
- **P1 (follow-up):** add a `threatmodel_jobs` table to
  [venery/store.py](../venery/store.py) (`id, status, stage, request_json,
  asset_id, error, timestamps`) so status survives restarts and the frontend can
  reattach to a job after a reload. This is the bridge toward an external queue
  if/when we go multi-process.

### 4. Progress stages

Emit `stage` transitions: `resolving_source → modeling → persisting → done`.
Polling clients read `stage` from `GET`; the optional SSE endpoint would push
them for a live UI. (Secret redaction is folded into `modeling` — it runs inside
`model_threats`, so there is no separate `redacting` stage.)

> **Implemented (P0):** as above, minus durable storage and SSE. `POST
> /api/threatmodel/jobs[/upload]`, `GET /api/threatmodel/jobs[/{id}]`,
> in-memory jobs capped at 500 with oldest-terminal eviction, concurrency via
> `PENTHOUND_LYMER_MAX_JOBS` (default 4), `CancelledError` marks a job
> `error` on shutdown. **The frontend now uses these job endpoints** —
> Lymer POSTs to `/jobs[/upload]`, polls `GET /jobs/{id}` (~1.2s), and
> renders a live stage tracker (queued → resolving_source → modeling →
> persisting → done) with an elapsed clock and bounded poll-retry. Follow-ups
> still open: graceful drain on shutdown (FastAPI lifespan), the P1 durable
> `threatmodel_jobs` table, SSE, and deprecating/removing the now-unused
> synchronous route.

### 5. Frontend impact

The UI currently POSTs and renders the returned `ThreatModelResult`. It must
change to: POST to `/jobs` → receive `job_id` → poll `GET /jobs/{id}` (or
subscribe to `/events`) → render `result` when `status == "done"`, show `stage`
meanwhile, and surface `error`. This is real frontend work and requires
`make web-build` after changes (UI is served from prebuilt static assets).

## Testing

- Unit: `ThreatModelJobManager` lifecycle (submit → running → done/error),
  concurrency cap, unknown-id → 404, error propagation from `model_threats`.
- API: `POST /jobs` returns 202 + id; `GET` reflects terminal state; mocked
  `model_threats` so no live LLM. Mirror the existing engine/redaction test
  style (mock the LLM call, assert on recorded state).
- No live-LLM dependency in CI — the LLM call is mocked throughout.

## Rollout

1. ~~Add `ThreatModelJobManager` + job endpoints (additive). Ship + test.~~ ✅ done
2. ~~Migrate the frontend to the job endpoints; `make web-build`.~~ ✅ done —
   Lymer polls `/jobs` and shows a live stage tracker.
3. Make `POST /api/threatmodel` delegate to the job manager (submit + poll);
   mark deprecated.
4. (P1) Persist jobs to the store; enable reattach-after-reload.

## Decisions needed before coding

1. **Execution model** — `asyncio` task on the existing loop (recommended,
   since the pipeline is already async) vs. a worker thread like `ScanManager`.
2. **Durability now or later** — in-memory for P0 (recommended) vs. add the
   `threatmodel_jobs` table up front.
3. **Back-compat** — additive endpoints + later deprecation (recommended) vs.
   hard switch of `POST /api/threatmodel` to async in one PR.
4. **Progress transport** — polling only (simplest) vs. add the SSE `/events`
   endpoint now.
5. **Concurrency cap** — what `MAX_CONCURRENT_JOBS` value, and is a per-tenant
   cap needed (ties into the auth/quota roadmap item).

## Rough effort

Backend (manager + endpoints + tests): ~1 day. Frontend migration: ~0.5–1 day.
P1 durable jobs table: ~0.5 day. Total ~2–2.5 days.
