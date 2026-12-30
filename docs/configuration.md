# Configuration

All configuration is environment-variable driven, with a small `Config` class
(`penthound/config/config.py`) providing defaults and persistence. Settings saved from
the UI are written to `~/.penthound/cli-config.json` and re-applied at startup.

## The `Config` model

`Config` is a class whose lowercase attributes define config keys: the attribute
value is the **default**, and the **environment variable name** is the attribute
name uppercased.

- **Precedence**: real OS environment variable (UPPERCASE) **>** value loaded from
  `cli-config.json` **>** class-attribute default. `Config.get("penthound_llm")` returns
  `os.getenv("PENTHOUND_LLM", <default>)`; `apply_saved` only sets `os.environ[var]` from
  the saved file when the var is not already set (unless forced), so a real env var
  always wins over the persisted value.
- **Persistence**: `~/.penthound/cli-config.json` stores an `{"env": {...}}` object of
  UPPERCASE→value. It is loaded into the environment once at startup
  (`apply_saved_config`, called at web import time before `create_app()`) and saved by
  `save_current_config` (and `PUT /api/config`). The file is `chmod 0600` (owner
  read/write only; the chmod is suppressed on platforms like Windows where it fails).
  An override path can be passed via `--config`, which clears any vars previously
  applied from the default config to avoid leakage.
- **Empty string = clear**: setting a tracked var to `""` removes it from persisted
  config.
- **LLM safety**: if any live LLM env var differs from the saved value, *all* saved
  LLM keys are dropped on load — preventing a stale base-URL/key combination.
- **Secrets**: never returned by the API. `GET /api/config` exposes
  `has_api_key`, `has_git_pat`, `has_defectdojo_api_key` as booleans. `PUT /api/config`
  accepts the secret values to set them.

## LLM

| Variable | Controls | Default |
|----------|----------|---------|
| `PENTHOUND_LLM` | LLM model id (LiteLLM). **Required** for any LLM feature. | — |
| `LLM_API_KEY` | LLM API key. | — |
| `LLM_API_BASE` | API base (1st choice for non-`penthound/` models). | — |
| `OPENAI_API_BASE` | API base fallback (2nd). | — |
| `LITELLM_BASE_URL` | API base fallback (3rd). | — |
| `OLLAMA_API_BASE` | API base fallback (4th). | — |
| `PENTHOUND_REASONING_EFFORT` | Reasoning effort (applied if model supports it). | `high` |
| `PENTHOUND_LLM_MAX_RETRIES` | Max LLM retries. | `5` |
| `LLM_TIMEOUT` | LLM request timeout (s). | `300` |
| `PENTHOUND_MEMORY_COMPRESSOR_TIMEOUT` | Memory-compressor timeout (falls back to `LLM_TIMEOUT`). | — |

> A `penthound/<base>` model id routes to the built-in placeholder base
> `https://models.example.invalid/api/v1` (constant, not a key). Use a normal
> LiteLLM id with your own `LLM_API_BASE` for real deployments.

## Penthound sandbox / runtime

| Variable | Controls | Default |
|----------|----------|---------|
| `PENTHOUND_IMAGE` | Sandbox container image. | `penthound-sandbox:0.1.0` |
| `PENTHOUND_RUNTIME_BACKEND` | `docker` or `kubernetes`. | `docker` |
| `PENTHOUND_SANDBOX_EXECUTION_TIMEOUT` | In-sandbox command timeout (s). | `120` |
| `PENTHOUND_SANDBOX_CONNECT_TIMEOUT` | Sandbox connect timeout (s). | `10` |
| `PENTHOUND_DISABLE_BROWSER` | Disable the browser tool when truthy. | `false` |
| `PENTHOUND_RESUME_SCANS` | Resume interrupted scans from their checkpoint after a restart, if the sandbox is still running. `0`/`false`/`no` disables it. (not a tracked key) | `true` |
| `PENTHOUND_POC_VERIFY_TIMEOUT` | PoC re-execution timeout (s). | `120` |
| `PERPLEXITY_API_KEY` | Enables the `web_search` tool. | — |
| `PENTHOUND_GIT_PAT` | Git PAT for private repo clone (also Lymer GitHub). Sent only over HTTPS to `PENTHOUND_GIT_HOSTS`. | — |
| `PENTHOUND_GIT_HOSTS` | Trusted Git hosts, comma-separated exact names. Only these receive the PAT, and only these may resolve to a private address. Add your self-hosted GitLab / GitHub Enterprise host; setting it replaces the default. | `github.com,gitlab.com` |
| `PENTHOUND_LOCAL_CODE_ROOT` | Allows local directories as scan targets, but only under this path. Unset disables them. | — |
| `PENTHOUND_SANDBOX_MODE` | Set **inside** the sandbox; flips the process to tool-server mode. (not a tracked key) | — |

## Kubernetes runtime (when `PENTHOUND_RUNTIME_BACKEND=kubernetes`)

| Variable | Controls | Default |
|----------|----------|---------|
| `PENTHOUND_K8S_NAMESPACE` | Sandbox pod namespace (else in-cluster namespace). | — |
| `PENTHOUND_K8S_HOST_GATEWAY` | Host gateway hostname. | `host.docker.internal` |
| `PENTHOUND_K8S_HOST_GATEWAY_IP` | Host gateway IP (adds hostAliases). | — |
| `PENTHOUND_K8S_SANDBOX_SERVICE_ACCOUNT` | Service account for sandbox pods. | — |
| `PENTHOUND_K8S_POD_TERMINATION_GRACE` | Pod termination grace (s). | `30` |

## Web server (not tracked `Config` keys)

| Variable | Controls | Default |
|----------|----------|---------|
| `PENTHOUND_DATA_DIR` | Working dir for run artifacts + `~/.penthound`. | — |
| `PENTHOUND_WEB_HOST` | Bind host. | `0.0.0.0` |
| `PENTHOUND_WEB_PORT` | Bind port. | `8080` |
| `PENTHOUND_WEB_RELOAD` | Uvicorn auto-reload when truthy. | — |

## Access control

Off until configured: with neither an OIDC provider nor an API key set, every caller is
a full local admin. See [Operations — Security posture](operations.md#security-posture).

| Variable | Controls | Default |
|----------|----------|---------|
| `PENTHOUND_ADMIN_API_KEY` | Bootstrap admin API key (secret). Use it to sign in and create further keys. | — |
| `PENTHOUND_OIDC_ISSUER` | OIDC issuer URL. OIDC is on once this and the client id are set. | — |
| `PENTHOUND_OIDC_CLIENT_ID` | OIDC client id (public client, Authorization Code + PKCE). | — |
| `PENTHOUND_OIDC_AUDIENCE` | Expected token audience. | — |
| `PENTHOUND_OIDC_JWKS_URL` | Signing-key URL; discovered from the issuer when unset. | — |
| `PENTHOUND_OIDC_ROLES_CLAIM` | Token claim holding the user's groups. | `groups` |
| `PENTHOUND_OIDC_ALGORITHMS` | Allowed signing algorithms, comma-separated. | `RS256` |
| `PENTHOUND_OIDC_GROUP_ROLES` | JSON map of group to role, e.g. `{"appsec": "operator"}`. | — |
| `PENTHOUND_OIDC_DEFAULT_ROLE` | Role added for every signed-in user. | — |
| `PENTHOUND_AUDIT_ENABLED` | Force the audit log on or off. | on once auth is configured |

Built-in roles: `admin`, `operator`, `viewer` and `connector`. Custom roles and API keys
are managed under **Settings → Access** and stored in `~/.penthound/`.

## DefectDojo

| Variable | Controls | Default |
|----------|----------|---------|
| `PENTHOUND_DEFECTDOJO_ENABLED` | Enable export. | `0` |
| `PENTHOUND_DEFECTDOJO_URL` | Base URL. | — |
| `PENTHOUND_DEFECTDOJO_API_KEY` | API token (secret). | — |
| `PENTHOUND_DEFECTDOJO_PRODUCT_ID` | Product id. | — |
| `PENTHOUND_DEFECTDOJO_ENGAGEMENT_ID` | Engagement id. | — |
| `PENTHOUND_DEFECTDOJO_TEST_ID` | Fixed test id (optional). | — |
| `PENTHOUND_DEFECTDOJO_CLOSE_OLD_FINDINGS` | Close stale findings on import. | `false` |
| `PENTHOUND_DEFECTDOJO_MINIMUM_SEVERITY` | Minimum severity filter. | — |
| `PENTHOUND_DEFECTDOJO_REDACT_POC` | Redact PoC content in export. | `0` |
| `PENTHOUND_DEFECTDOJO_PUSH_MODE` | `realtime` / `batch` / `both`. | `both` |

## Lymer — Confluence (optional)

| Variable | Controls |
|----------|----------|
| `PENTHOUND_CONFLUENCE_BASE_URL` | Confluence base URL. |
| `PENTHOUND_CONFLUENCE_EMAIL` | Account email (HTTP basic). |
| `PENTHOUND_CONFLUENCE_API_TOKEN` | API token (secret). |

## Lymer — runtime

| Variable | Controls | Default |
|----------|----------|---------|
| `PENTHOUND_LYMER_REDACT` | Scrub secrets from source text before it is sent to the LLM. Set to a falsey value (`0`/`false`/`no`/`off`) to disable. | `true` |
| `PENTHOUND_LYMER_MAX_JOBS` | Max concurrent async threat-model jobs (`/api/threatmodel/jobs`). | `4` |

## Venery store (not a tracked `Config` key)

| Variable | Controls | Default |
|----------|----------|---------|
| `VENERY_DB_PATH` | SQLite DB path. Read via raw `os.environ.get` (not a `Config` attribute), so it is **not** persisted through the UI / `PUT /api/config`. | `~/.penthound/venery.db` |

## Telemetry

| Variable | Controls | Default |
|----------|----------|---------|
| `PENTHOUND_TELEMETRY` | Master telemetry toggle (resolves **off** when unset). | `0` |
| `PENTHOUND_OTEL_TELEMETRY` | OTel override (precedence over master). | — |
| `PENTHOUND_POSTHOG_TELEMETRY` | PostHog override (precedence over master). | — |
| `PENTHOUND_POSTHOG_API_KEY` | Your PostHog project key. Nothing is sent to PostHog while unset. | — |
| `TRACELOOP_BASE_URL` | OTLP endpoint base (`{base}/v1/traces`). | — |
| `TRACELOOP_API_KEY` | OTLP bearer key (secret). | — |
| `TRACELOOP_HEADERS` | Extra OTLP headers (JSON). | — |

## Other / environment-detected

| Variable | Controls |
|----------|----------|
| `CAIDO_API_TOKEN` | Caido proxy GraphQL auth (set by the sandbox entrypoint; not a tracked key). |
| `DOCKER_HOST` | Docker daemon host detection. |
| `KUBERNETES_SERVICE_HOST` | In-cluster detection (set by Kubernetes). |

## Keys read but not declared in `Config`

These are read via raw `os.getenv` / code fallbacks and are therefore **not**
persisted by `save_current_config`: `PENTHOUND_SANDBOX_MODE`, `DOCKER_HOST`,
`KUBERNETES_SERVICE_HOST`, `PENTHOUND_DATA_DIR`, `PENTHOUND_WEB_HOST`, `PENTHOUND_WEB_PORT`,
`PENTHOUND_WEB_RELOAD`, `CAIDO_API_TOKEN`, `VENERY_DB_PATH`
(default `~/.penthound/venery.db`).
