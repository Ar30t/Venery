# Getting started

This guide gets Venery Security running locally and walks through a first threat
model and a first scan.

## Prerequisites

- **Python ≥ 3.12** and [`uv`](https://github.com/astral-sh/uv).
- **Node.js** (to build the React UI) — the build uses `npm`.
- **Docker** — required for Penthound scanning (the default sandbox runtime).
  Kubernetes is an alternative backend (see [Operations](operations.md)).
- An **LLM** reachable via [LiteLLM](https://github.com/BerriAI/litellm) — OpenAI,
  Anthropic, Gemini, OpenRouter, a self-hosted OpenAI-compatible endpoint, etc.

## Install

```bash
uv sync                 # core install
# uv sync --extra kubernetes   # add the Kubernetes runtime backend
# uv sync --extra sandbox      # tools that run *inside* the sandbox image
```

The repository is one Python project (`penthound-agent`) containing three packages:
`penthound`, `lymer`, `venery`.

## Build the UI

The React app is built into `penthound/web/static/`, which the server serves directly:

```bash
make web-build          # cd web && npm install && npm run build
```

If `penthound/web/static/` is absent, the server still runs as a pure JSON API; only
the browser UI is unavailable.

## Configure an LLM

Penthound and Lymer use the same platform LLM, resolved from environment variables
(or **Settings** in the UI, which persists them to `~/.penthound/cli-config.json`):

```bash
export PENTHOUND_LLM="openai/gpt-4o"          # any LiteLLM model id
export LLM_API_KEY="sk-..."
# export LLM_API_BASE="https://your-openai-compatible-endpoint/v1"
```

Notes:

- `PENTHOUND_LLM` is **required** before any LLM feature works. The readiness probe
  (`/api/health/ready`) returns 503 until it is set.
- A model id prefixed `penthound/...` routes to a built-in placeholder API base
  (`https://models.example.invalid/api/v1`) — replace it or use a normal LiteLLM
  model id and your own `LLM_API_BASE`.
- See [Configuration](configuration.md) for every key, including `LLM_TIMEOUT`,
  `PENTHOUND_REASONING_EFFORT`, and `PENTHOUND_LLM_MAX_RETRIES`.

## Build the sandbox image (for Penthound scans)

Penthound runs each scan in a Kali-based container that bundles the security toolset
(nmap, nuclei, sqlmap, ffuf, semgrep, trivy, a headless browser, the Caido proxy,
and more):

```bash
make sandbox-build      # builds penthound-sandbox:0.1.0
```

This image name is the default of `PENTHOUND_IMAGE`. Lymer does **not** need the
sandbox.

## Run the server

```bash
make run-web            # uv sync --extra kubernetes && uv run penthound-web  →  http://localhost:8080
```

> `make run-web` always installs the `kubernetes` extra first, even when you use
> the default Docker backend. To skip that, run `uv run penthound-web` directly.

Environment knobs: `PENTHOUND_WEB_HOST` (default `0.0.0.0`), `PENTHOUND_WEB_PORT`
(default `8080`), `PENTHOUND_WEB_RELOAD`, `PENTHOUND_DATA_DIR` (the working directory the
server `chdir`s into, so run artifacts under `penthound_runs/` resolve relative to it).
The shared SQLite store defaults to `~/.penthound/venery.db` (override with
`VENERY_DB_PATH`) — it follows `$HOME`, not `PENTHOUND_DATA_DIR`.

Health endpoints:

- `GET /api/health` — liveness, always `200`.
- `GET /api/health/ready` — checks the runtime backend (Docker present, or
  Kubernetes reachable) **and** that `PENTHOUND_LLM` is set; `503` otherwise.

> **Set up sign-in before sharing this server.** It starts with no login, listens on all
> network interfaces and has permissive CORS. For local use, start it with
> `PENTHOUND_WEB_HOST=127.0.0.1`. Before anyone else can reach it, configure an API key
> or OIDC. See [Operations — Security posture](operations.md#security-posture).

## First threat model (Lymer)

1. Open the UI, go to **Lymer**.
2. Describe a system in free text (or point at a GitHub repo / Confluence page /
   upload a PRD PDF).
3. You get a STRIDE threat register, a trust-boundary diagram, and per-threat
   severity. Threats are stored as findings with `status=predicted`.
4. You can hand-pick threats and "send to Penthound" to seed a scan.

## First scan (Penthound)

1. Go to **New scan**.
2. Provide a target: a **repository URL** (white-box, source-aware) and/or a
   **deployed URL** (black-box). Optionally set a branch, instructions, and a scan
   mode (`quick` / `standard` / `deep`).
3. Start the scan. The server warms up the LLM, prepares targets (cloning repos if
   needed), and launches the agent in a background thread inside a fresh sandbox.
4. Watch the live agent activity, tool calls, and findings stream in over a
   WebSocket on the **Scan** page.
5. Each finding includes a CVSS 3.1 vector, a proof-of-concept, and — when the
   sandbox is available — a `verified` flag from re-executing that PoC.

Scan artifacts are written under `penthound_runs/<run-name>/` (see
[Operations — Run artifacts](operations.md#run-artifacts-on-disk)).

## See the unified view (Reports)

**Reports** aggregates findings from every module against shared assets, shows the
posture score and grade, and lets you change finding status (e.g. mark a threat
`mitigated`). See [Shared store & posture](shared-store.md).

## Next steps

- [Architecture](architecture.md) — how it all fits together.
- [Configuration](configuration.md) — wire up DefectDojo, SSO, and the rest.
- [Operations](operations.md) — production deployment and its caveats.
