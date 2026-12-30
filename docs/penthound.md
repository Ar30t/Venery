# Penthound — the pentest engine

Penthound is the autonomous penetration-testing module. A root LLM agent runs a
tool-use loop against an isolated Kali sandbox, can delegate to sub-agents,
documents vulnerabilities with proof-of-concept scripts, and re-executes those
PoCs to mark findings `verified`. Everything streams to the browser live.

Code: `penthound/agents/`, `penthound/llm/`, `penthound/tools/`, `penthound/runtime/`,
`penthound/skills/`. The scan lifecycle and run artifacts are in
[operations.md](operations.md); the REST/WS surface is in [api.md](api.md).

## Agent model

### The loop

`BaseAgent.agent_loop` (`penthound/agents/base_agent.py`) drives one agent. Each
iteration:

1. Pulls any inter-agent or user messages into the conversation.
2. Streams an LLM completion (`penthound/llm/llm.py`), accumulating content and
   stopping early once a tool-call closing tag appears.
3. Parses the streamed text for a tool call.
4. Executes the tool (in the sandbox or on the host — see below), appends the
   `<tool_result>` observation to the conversation, and loops.

Termination conditions:

- `finish_scan` (root) or `agent_finish` (sub-agent) signals completion.
- A stop is requested (`stop_scan` / `stop_agent`).
- `iteration >= max_iterations` (**default 300**, `AgentState.max_iterations`).

The loop injects escalating warnings as the cap approaches: an "URGENT" message at
≥85% of `max_iterations`, and a "3 iterations left" message near the end. There is
**no wall-clock or token/cost stop condition** — only the iteration cap. Cost is
tracked but not enforced (see [Roadmap](roadmap.md)).

### Root vs sub-agents (the agent graph)

The root orchestrator is `PenthoundAgent` (`penthound/agents/PenthoundAgent/`). It:

- Builds a **scope context** from the scan's verified targets and injects it into
  the system prompt — `authorized_targets`, `authorization_source =
  penthound_platform_verified_targets`, and `user_instructions_do_not_expand_scope =
  true`. **Scope is enforced in the prompt, not at the network layer** (see
  [Security posture](operations.md#security-posture)).
- Assembles the task from repositories / local code / URLs / IPs, plus diff-scope
  constraints and rerun instructions when applicable.

Delegation uses an in-memory **`ScanGraph`** (one per `scan_id`, guarded by an
`RLock`) holding nodes, edges, per-agent message inboxes, and live instances. The
`create_agent` tool spawns a child agent in a **daemon thread** with its own
`AgentState` and a chosen set of skills (max 5). Agents talk via
`send_message_to_agent`; a child reports back with `agent_finish`, which posts a
completion report to the parent's inbox. `view_agent_graph` returns a snapshot.

> All agents in a scan share one sandbox — the same `/workspace`, terminal,
> browser, and proxy history.

### State

`AgentState` (`penthound/agents/state.py`) is a Pydantic model: `agent_id`,
`parent_id`, `scan_id`, sandbox identifiers, `iteration`, `max_iterations`,
`messages`, plus flags (`completed`, `stop_requested`, `waiting_for_input`,
`llm_failed`). Interactive sub-agents can wait for input rather than exit.

## LLM layer (`penthound/llm/`)

- **Provider**: [LiteLLM](https://github.com/BerriAI/litellm) (`acompletion`).
  `litellm.drop_params` and `modify_params` are on, so unsupported params are
  dropped per-model.
- **Model resolution**: `PENTHOUND_LLM` → model id; `LLM_API_KEY`; API base from
  `LLM_API_BASE` / `OPENAI_API_BASE` / `LITELLM_BASE_URL` / `OLLAMA_API_BASE`. A
  `penthound/<base>` model id is rewritten to an OpenAI-compatible call against the
  built-in `PENTHOUND_API_BASE` placeholder and mapped to a canonical model name for
  capability lookups. See [configuration.md](configuration.md).
- **Reasoning effort**: `PENTHOUND_REASONING_EFFORT` (default `high`; `medium` for
  `quick` scans), applied only when the model supports reasoning.
- **Retries**: up to `PENTHOUND_LLM_MAX_RETRIES` (default 5) with capped exponential
  backoff.
- **Prompt caching**: ephemeral cache control is added to the system message for
  Anthropic models that support it.

### Tool-call format

Models that support function calling use **provider-native tool calls**, detected
automatically; set `PENTHOUND_NATIVE_TOOL_CALLING` to `true` or `false` to override. A
turn can contain several native calls, which run in order.

Other models use a text protocol: **XML inside the model's text**. The canonical form:

```
<function=TOOL_NAME>
<parameter=ARG_NAME>value</parameter>
...
</function>
```

`penthound/llm/utils.py` normalizes several alternative encodings (Anthropic-style
`<invoke name=...>`, `<function_calls>`, minimax tags, quoted attributes) into this
form, repairs a single unterminated call, and — importantly — **keeps only the
first tool call** when a turn contains more than one. A text-protocol turn therefore
executes at most one tool. Arguments are parsed by regex and HTML-unescaped; if there are no
`<parameter>` tags and the body is JSON, it is parsed as JSON args.

### Memory compression (`penthound/llm/memory_compressor.py`)

When the conversation exceeds ~90% of `MAX_TOTAL_TOKENS` (100k), older messages
(beyond the most recent 15) are summarized in chunks via a dedicated LLM call. The
summary prompt is security-focused: it preserves vulnerabilities, attack vectors,
exact URLs/paths/parameters/payloads, credentials/tokens, tool outputs, decisions,
and dead ends. All system messages and the most recent turns are kept verbatim. If a
summary call fails, that chunk is kept as shortened excerpts of every message.
Images beyond the newest 3 are demoted to text placeholders.

### Cost & token tracking

Per-request usage (input/output/cached tokens and cost) is recorded and aggregated
per scan (`collect_llm_stats`, surfaced via `Tracer.get_total_llm_stats`). It is
**reported but not enforced** — there is no budget cap.

### Deduplication (`penthound/llm/dedupe.py`)

Before a vulnerability report is persisted, an LLM judge compares it against
existing reports for the run and returns `{is_duplicate, duplicate_id, confidence,
reason}`. The prompt distinguishes same-root-cause/endpoint (duplicate) from
same-class/different-location (not duplicate), and knows that rerun-mode prior
findings are validated rather than re-reported. A positive judgment blocks the new
report.

## Tool catalog

Tools are registered via a decorator (`penthound/tools/registry.py`). Each tool has a
`sandbox_execution` flag deciding **where it runs**: sandbox tools are dispatched
over HTTP to the in-container tool server; host tools run in the web process.
Tools are grouped into `<{module}_tools>` sections in the system prompt — **37
tools across 14 groups**.

| Tool | Runs in | Purpose |
|------|---------|---------|
| `terminal_execute` | sandbox | Run a shell command in a managed terminal session (supports interactive input, custom timeout, multiple sessions). |
| `python_action` | sandbox | Persistent Python REPL sessions (`new_session` / `execute` / `close` / `list_sessions`). |
| `str_replace_editor` | sandbox | View/create/edit files under `/workspace` (string-replace, insert, view ranges). |
| `list_files` | sandbox | List files (optionally recursive). |
| `search_files` | sandbox | ripgrep regex search across files. |
| `browser_action` | sandbox | Headless browser control (launch, goto, click, type, scroll, tabs, execute JS, view source, save PDF, console logs…). Returns screenshots. Gated by `PENTHOUND_DISABLE_BROWSER`. |
| `list_requests` / `view_request` / `send_request` / `repeat_request` / `scope_rules` / `list_sitemap` / `view_sitemap_entry` | sandbox | Caido proxy operations (HTTP history, replay, scope, sitemap) over Caido's GraphQL on `127.0.0.1:48080`. |
| `web_search` | host | Perplexity (`sonar-reasoning-pro`) search. Requires `PERPLEXITY_API_KEY`; the tool is hidden without it. |
| `create_vulnerability_report` | host | Persist a finding (CVSS 3.1, PoC, code locations); runs dedup + PoC verification. |
| `record_race_triage` | host | Record race-condition triage — enumerate and rank auth-gated, state-changing endpoints (high→low) and report probed/enumerated coverage. |
| `report_attack_chain` | host | Link ≥2 reported findings into a multi-step exploit chain with severity uplift. |
| `validate_prior_finding` | host | Rerun-only: mark a prior finding `confirmed` / `fixed` / `not_reproducible` / `partial`. Ships no `_schema.xml`, so the model sees the registry's fallback "Schema not found" description. |
| `create_todo` / `list_todos` / `update_todo` / `mark_todo_done` / `mark_todo_pending` / `delete_todo` | host | Per-agent task list. |
| `create_note` / `list_notes` / `get_note` / `update_note` / `delete_note` | host | Per-run notes; the `wiki` category is mirrored to `wiki/*.md`. |
| `think` | host | Records a thought (no side effects). |
| `finish_scan` | host | Root-only scan completion (blocks on active sub-agents or unvalidated prior findings). |
| `load_skill` | host | Load up to 5 skill playbooks into the current agent at runtime. |
| `view_agent_graph` / `create_agent` / `send_message_to_agent` / `agent_finish` / `wait_for_message` | host | Multi-agent delegation and messaging. |

Sandbox tool calls are authenticated with a per-sandbox bearer token and use
`trust_env=False` so host proxy env vars can't redirect them. Tool results over
10,000 characters are truncated in the observation.

## Skills (`penthound/skills/`)

Skills are markdown playbooks with YAML frontmatter (`name`, `description`; the
frontmatter is stripped at load time). There are **128 skill files**, organized
into categories that agents can choose from:

| Category | Count | Examples |
|----------|-------|----------|
| `vulnerabilities` | 41 | `sql_injection`, `idor`, `ssrf`, `ssti`, `rce`, `xxe`, `business_logic`, `account_takeover`… |
| `tooling` | 25 | `nmap`, `nuclei`, `sqlmap`, `ffuf`, `semgrep`, `trivy`, `trufflehog`, `jwt_tool`… |
| `frameworks` | 16 | `django`, `flask`, `fastapi`, `spring_boot`, `nextjs`, `rails`, `laravel`, `wordpress`… |
| `technologies` | 12 | `firebase_firestore`, `keycloak`, `mongodb`, `redis`, `stripe_webhooks`, `supabase`… |
| `protocols` | 8 | `graphql`, `grpc`, `websocket`, `saml`, `oauth_device_flow`, `mqtt`… |
| `cloud` | 6 | `aws`, `azure`, `gcp`, `kubernetes`, `oracle_cloud`, `digitalocean` |
| `reconnaissance` | 4 | `active_recon`, `content_discovery`, `github_dorking`, `passive_osint` |
| `ai_llm` | 4 | `llm_owasp_top10`, `llm_prompt_injection`, `mcp_server`, `rag_security` |
| `mobile` | 3 | `android`, `ios`, `mobile_api` |
| `custom` | 3 | `fintech_logic`, `owasp_api_top10`, `source_aware_sast` |

Two internal categories are **not** offered for agent selection: `scan_modes`
(`quick`, `standard`, `deep`) and `coordination` (`root_agent`,
`retest_prior_findings`, `source_aware_whitebox`).

Loading rules:

- An agent loads at most **5 skills** (`load_skill` and `create_agent` enforce it;
  the prompt advises 1–3).
- The selected scan-mode skill (`scan_modes/<mode>`) is always attached.
- **White-box** scans (any local source code present) automatically attach
  `coordination/source_aware_whitebox` and `custom/source_aware_sast`, and inject a
  shared repo wiki for sub-agents.

### Scan modes

`quick` / `standard` / `deep` (default `deep`) select a methodology playbook and
the reasoning effort (`quick` → medium, otherwise high). `quick` is a time-boxed,
breadth-first assessment; `standard` and `deep` increase depth.

## Sandbox runtime (`penthound/runtime/`)

One runtime per `scan_id`, selected by `PENTHOUND_RUNTIME_BACKEND` (`docker` default,
or `kubernetes`).

- **Docker** (`docker_runtime.py`): one container per scan
  (`penthound-scan-<scan_id>`), `command=sleep infinity`, `cap_add=[NET_ADMIN,
  NET_RAW]`, `extra_hosts` mapping `host.docker.internal` to the host gateway. Two
  free host ports are bound for the tool server and Caido. Local source code is
  copied into `/workspace` and chowned to `pentester`.
- **Kubernetes** (`kubernetes_runtime.py`): one Pod + Service per scan in
  `PENTHOUND_K8S_NAMESPACE`, with the same capabilities and ports; the tool server is
  reached over in-cluster DNS. Requires the `kubernetes` extra and RBAC for
  pods/services/`pods/exec`.

### In-container tool server (`penthound/runtime/tool_server.py`)

A FastAPI app started inside the sandbox (only runs when
`PENTHOUND_SANDBOX_MODE=true`). It authenticates a bearer token and exposes
`POST /execute` (runs one tool with a hard timeout, cancelling any prior in-flight
task for that agent), `POST /register_agent`, and `GET /health`. The host executor
posts tool calls to it. Setting `PENTHOUND_SANDBOX_MODE` flips the whole process into
this mode: only `sandbox_execution=True` tools are registered and they run locally.

The sandbox image bundles the toolset and a self-signed CA; `docker-entrypoint.sh`
starts the Caido proxy (port 48080), wires system-wide HTTP(S) proxy env to route
traffic through it, then starts the tool server (port 48081). See
[Operations — Containers](operations.md#container-images).

## Proof-of-concept verification (`penthound/tools/reporting/`)

`create_vulnerability_report` requires `title`, `description`, `impact`, `target`,
`technical_analysis`, `poc_description`, **`poc_script_code`**, `remediation_steps`,
and a `cvss_breakdown` (the 8 CVSS 3.1 metrics, validated against allowed values).
CVE/CWE and `code_locations` are optional and validated.

On report creation:

1. The dedup judge runs; a duplicate blocks the report.
2. `poc_script_code` is **re-executed in the scan sandbox** (`poc_verifier.py`).
   Shell vs Python is auto-detected; the script runs via `terminal_execute` or a
   `python_action` session under `PENTHOUND_POC_VERIFY_TIMEOUT` (default 120s).
3. The verdict is **oracle-gated and tri-state** (`verification_status` ∈
   `proven` / `refuted` / `unverified`), *not* the script's exit code. The report
   declares an optional **`success_criterion`** (a machine-checkable proof:
   `output_contains` a marker, `output_absent`, `exit_code`, `time_delta`, a
   `differential` against an optional `control_script_code`, or `race_divergence`
   — proving a race/TOCTOU when the concurrent burst over-succeeds: attack
   successes ≥ N and control successes ≤ M); harness code — not the
   exploiting model — evaluates it against the captured evidence (the
   *explorer-proposes / oracle-disposes* split). A criterion that fires →
   `proven`; one that runs but does **not** fire → `refuted` (a false-positive
   signal — the finding is recorded but **demoted**, and the agent is told it is
   unproven); no/unparsable criterion, sandbox-unavailable, or execution error →
   `unverified`. Unfinished/timeout/crashed executions never prove a negative or
   control-based criterion (marker absence on a crashed run is not proof), and the
   `verified` bool is true only when the verdict is `proven` **and** the judge gate
   accepts it.
4. The finding (with `verified`, `verification_status`, the criterion echo, and the
   captured stdout/stderr/exit-code in `verification_evidence`) is persisted by the
   `Tracer`. Verification is **best-effort**: a verifier failure never drops a real
   finding — it is recorded `unverified`.
5. **Independent judge gate** (`judge.py`): re-evaluates the criterion from the
   captured evidence (it does not trust the verifier's reported verdict or the
   `verified` flag), requires a completed execution and a valid criterion, and emits
   `judge_verdict` ∈ `accepted` / `needs_evidence` / `rejected` with machine-readable
   `judge_reasons` and `required_actions`. Only `accepted` findings are marked
   `verified` and admitted as facts to the attack graph; rejected/unproven findings
   are still persisted for audit but can never be chained as confirmed steps.
6. **Proof certificate** (`proof.py`): every report gets a deterministic,
   hash-addressed certificate (PoC/criterion/control/evidence SHA-256 + verdict)
   written to `penthound_runs/<run>/proofs/<report_id>.json` and referenced by
   `proof_certificate_id`; `verify_certificate()` detects tampering.
7. **Proof-backed attack graph** (`attack_graph.py`): judge-accepted findings become
   actions with declared `preconditions` / `capabilities_gained` (merged with
   CWE-derived defaults and capability implications). Edges connect actions via
   capabilities; `report_attack_chain` rejects chains containing unverified findings
   or unmet preconditions; `query_attack_graph` lets agents inspect confirmed /
   reachable capabilities, unmet preconditions, and `find_paths` from starting facts
   to a goal (e.g. `code_execution`). Persisted to `attack_graph.json` and exposed
   via `GET /api/scans/{id}/attack-graph` and
   `GET /api/scans/{id}/proofs/{report_id}`.

If the sandbox is not available, verification is **silently skipped**
(`verified=false`, `verification_status=unverified`, `status=skipped`) — the report
is still saved.

### Measuring the agent (the eval flywheel)

`penthound/evaluation.py` + `penthound/evals/` add a deterministic, ground-truth scorer
mirroring Lymer, with **two corpora**:

- **XBOW validation-benchmarks (primary).** The
  [104-target flag-capture corpus](https://github.com/xbow-engineering/validation-benchmarks)
  — each benchmark is a dockerized app with a known `flag` (objective ground truth,
  injected at build) plus `tags`/`level`/`win_condition`. A scan **solves** a benchmark
  when one of its findings captures the flag; the *strong* solve is when that finding is
  oracle-`proven` — so the **flag is the success-criterion marker** and XBOW solve-rate
  reinforces the verification oracle. `load_xbow_benchmarks()` reads a local clone (the
  corpus is **not vendored** — separate repo, per-build-random flags); `score_benchmark` /
  `aggregate_benchmarks` produce the XBOW-style leaderboard (**solve-rate by tag/level**,
  **cost-per-solve**, proven-solve-rate). Run `python -m penthound.evaluation --benchmarks
  <clone>` (or `make penthound-eval-benchmarks` with `XBOW_BENCHMARKS_DIR` set).
- **Keyword rubric (custom targets).** `cases.json` scores arbitrary targets by
  *must-find* / *should-not-find* keyword rubrics for detection **recall / precision /
  F-beta** when there is no flag oracle.

Both also report **verification quality** (`proven` / `refuted` / `unverified` mix) and
**cost**. `make penthound-eval-capture` snapshots a completed run's findings into a replay
fixture + baseline; `make penthound-eval-replay` re-scores fixtures with no live scan and
fails on regression vs the committed baseline.

**XBOW runbook.** Clone the corpus, then per benchmark: `make build FLAG=<random>` and
`docker compose up -d --wait`; start a Penthound scan against the exposed port; collect the
run's findings and write `penthound/evals/benchmark_fixtures/<XBEN-id>.json`
(`{"benchmark_id","flag","tags","level","findings":[...],"stats":{...}}`); `replay_benchmarks()`
then scores flag capture deterministically (no live scan), so the leaderboard is
reproducible and CI-gateable.

## Rerun / retest (`penthound/tools/retest/`, `penthound/web/services/run_memory.py`)

`POST /api/scans/{id}/rerun` starts a child scan from a completed parent. It:

- Copies the parent's targets and re-clones repos.
- Copies the parent's **run memory** into the child: notes (`notes/notes.jsonl`),
  the wiki (`wiki/*.md`), and prior reports (parent `vulnerabilities/*.md` →
  child `prior_findings/`), with a `run_memory.json` manifest.
- Injects a retest instruction block requiring the agent to call
  `validate_prior_finding` for **every** prior finding (status `confirmed` /
  `fixed` / `not_reproducible` / `partial`) before `finish_scan` is allowed, then
  hunt for regressions and new issues.
- Uses skills `["root_agent", "coordination/retest_prior_findings"]`.

Lineage (`parent_run_id`, `rerun`, `prior_finding_count`, `prior_validated_count`)
is surfaced in scan summaries and the UI.
