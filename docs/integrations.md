# Integrations

Venery Security talks to several external systems. All credentials are
environment-driven (and settable from **Settings** in the UI). Secrets are never
returned by the API — only `has_*` booleans. Every key is listed in
[configuration.md](configuration.md).

| Integration | Used by | Auth | Required to function |
|-------------|---------|------|----------------------|
| LLM (LiteLLM) | Penthound, Lymer | API key | Yes (`PENTHOUND_LLM`, `LLM_API_KEY`) |
| DefectDojo | Penthound export | API token | Optional |
| Perplexity | Penthound `web_search` tool | API key | Optional |
| PostHog / OTLP | Telemetry | key / endpoint | Optional, **off by default** |

---

## LLM (LiteLLM)

Penthound agents and Lymer use the same platform LLM through LiteLLM. Resolution
(`penthound/config/config.py`, `resolve_llm_config`):

- `PENTHOUND_LLM` — model id (any LiteLLM id). Required.
- `LLM_API_KEY` — API key.
- API base — first set of `LLM_API_BASE` / `OPENAI_API_BASE` / `LITELLM_BASE_URL` /
  `OLLAMA_API_BASE`.
- A `penthound/<base>` model id routes to the built-in **placeholder** base
  `https://models.example.invalid/api/v1` and is mapped to a canonical model name
  for capability lookups. Use a normal LiteLLM id + your own base for real use.

See [penthound.md](penthound.md#llm-layer-penthoundllm) for timeout, retry, reasoning-effort, and
caching behavior.

---

## DefectDojo (Penthound export)

`penthound/integrations/defectdojo/` — optional export of validated Penthound findings.
Separate from the venery store (it does not read/write it).

- **Auth**: API token (`Authorization: Token <key>`).
- **Enablement**: off unless `PENTHOUND_DEFECTDOJO_ENABLED` is truthy; "configured"
  also requires URL, API key, product id, and engagement id.
- **Push modes** (`PENTHOUND_DEFECTDOJO_PUSH_MODE`): `realtime` (per finding as it's
  created), `batch` (one `import-scan` at the end), or `both` (default).
- **Mapping** (`mapper.py`): findings map to DefectDojo fields with column-length
  limits enforced, a CVSS 3.1 vector built from the breakdown, CWE/CVE normalized,
  `steps_to_reproduce` assembled from technical analysis + PoC (+ PoC script,
  redactable via `PENTHOUND_DEFECTDOJO_REDACT_POC`) + verification evidence, and the
  `verified` flag propagated.
- **Test lifecycle** (`client.py`): `ensure_test()` reuses a configured/fixed test,
  reuses one titled `Penthound - <run>`, or creates a new test under the engagement.
  Batch import uses `scan_type = "Generic Findings Import"` via `import-scan`.
  HTTP calls retry on connection errors and 429/5xx.
- **Validate**: `GET /api/defectdojo/validate` probes engagement/product/test-type/
  environment.

Configure via the Penthound **Integrations** page or `PENTHOUND_DEFECTDOJO_*` env vars.

---

## Telemetry (PostHog / OTLP)

`penthound/telemetry/`.

- **Off by default.** `PENTHOUND_TELEMETRY` resolves disabled unless explicitly
  enabled; `PENTHOUND_OTEL_TELEMETRY` / `PENTHOUND_POSTHOG_TELEMETRY` can override per
  channel.
- **PostHog**: sends usage totals and errors, only when `PENTHOUND_POSTHOG_API_KEY` is set
  to your own project key. No key ships with the product.
- **OTLP/Traceloop**: remote trace export only when both `TRACELOOP_BASE_URL` and
  `TRACELOOP_API_KEY` are set (`{base}/v1/traces`), optional `TRACELOOP_HEADERS`.
- **Sanitization**: a sanitizer redacts secret-looking keys/values (api keys,
  tokens, passwords, cookies, authorization) and omits screenshots before any
  telemetry leaves the process.

The Tracer writes its per-run events to `events.jsonl` in the run dir **only when
telemetry is enabled** — `_emit_event` returns early when `_telemetry_enabled`
(`is_otel_enabled()`) is false, which is the default (`PENTHOUND_TELEMETRY="0"`), so no
`events.jsonl` is produced unless you turn telemetry on. The web layer separately and
always persists its own UI event envelopes to `scan_events.jsonl` (that file is what
backs the WebSocket history replay) — see
[operations.md](operations.md#run-artifacts-on-disk).
