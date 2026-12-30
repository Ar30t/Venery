# Roadmap

A prioritized plan to improve Venery Security, grounded in the current code. Items
are derived from gaps visible in the implementation today — not aspirational
features. "Shipped" describes what already works; everything else is **planned**.

## Maturity snapshot

The platform has a complete, working spine: an agentic pentest engine with sandbox
isolation and PoC re-verification, STRIDE threat modeling (Lymer), a shared
findings store with a posture score, a unified Reports view, and a polished UI.
Sign-in (OIDC or API keys), role-based access, an audit log, native tool calling and
scan checkpoint/resume have also shipped.

The biggest gaps to production are, in order: **trust/safety** (access control is off
until configured, permissive CORS, scope is prompt-only, broad sandbox egress),
**data integrity** (unvalidated finding inputs,
naive correlation, non-atomic sync), **engineering discipline** (no CI; checks and
eval suites run only through local Make targets; coverage measured on `penthound` only
with the two sibling packages unmeasured), and **operability**
(single-node state, no cost ceiling).

```mermaid
flowchart TD
  P0[P0 Safety: secure defaults + egress + secrets discipline] --> P1[P1 Data integrity: validate + correlate + atomic sync]
  P1 --> P2[P2 Engineering: CI + coverage to all packages]
  P2 --> P3[P3 Engine: cost/quotas + kill-switch + benchmark]
  P3 --> P4[P4 Operability: multi-replica + observability]
  P4 --> P5[P5 Coverage: Lymer depth + richer reports]
```

---

## P0 — Safety & trust (do first)

| Item | Why | Where |
|------|-----|-------|
| **Secure by default** | Access control ships but is optional: until an OIDC issuer or API key is set, every caller is a full local admin, and the server binds `0.0.0.0` by default. An unconfigured instance on a shared network is fully open. | `penthound/web/__main__.py` — bind to localhost, or refuse a non-local bind, until auth is configured. |
| **Fix CORS** | `allow_origins=["*"]` + `allow_credentials=True` is a permissive, contradictory combo. | `penthound/web/app.py` — restrict origins; drop credentials or pin origins. |
| **Network egress allowlist for the sandbox** | Scope lives only in the agent prompt; sandboxes have `NET_ADMIN`/`NET_RAW` and (in K8s) `egress: - {}` (unrestricted). A confused/jailbroken agent can reach anything. | Derive an allowlist from scan targets; tighten the `penthound-sandbox` egress in `deploy/kubernetes/networkpolicy.yaml`. |
| **Keep secrets out of Git (verify on every change)** | Today the manifests are clean — `secret.example.yaml` is a `REPLACE_ME` template, excluded from `kustomization.yaml`, with out-of-band `kubectl create secret` guidance. The risk is regression: a real `secret.yaml` slipping into the repo, or LLM/Git/integration creds being committed. | Add gitleaks pre-commit + CI (see P2); document the externalized-secret flow and consider sealed-secrets / ExternalSecrets. |

---

## P1 — Data integrity

| Item | Why | Where |
|------|-----|-------|
| **Validate finding inputs against the enums** | `POST /api/findings` and `PATCH /api/findings/{id}` accept free-form `severity`/`status`/`source` strings, bypassing the model `Literal`s — anyone can set `fixed` (inflating posture) or a typo'd severity (default weight). | `venery/api.py` — reuse the `Severity`/`Status`/`Source` enums. |
| **Improve correlation precision** | `correlate.py` does substring keyword matching on high-collision tokens (`auth`, `token`, `session`); it can auto-promote unrelated threats to `confirmed` when Penthound findings are synced. | `venery/correlate.py` — word-boundary matching, asset scoping, and/or confidence-gated promotion. |
| **Make sync atomic** | `_sync_scan_to_store` deletes then re-adds findings on separate connections; a crash mid-loop loses the asset's findings. | `penthound/web/api/scans.py` — wrap snapshot-replace in one transaction; same pattern in module `sync-findings`. |
| **Guard snapshot-replace on partial upstream failure** | A module sync can replace a full snapshot with a smaller one when an upstream is briefly down. | Module `api.py` — only snapshot-replace on a complete, successful fetch. |
| **SQLite durability** | The store sets a 5s `busy_timeout` but not WAL, and has no schema-version tracking. | `venery/store.py` — evaluate WAL (not safe on network filesystems such as EFS); add a schema-version/migration table. |

---

## P2 — Engineering discipline

| Item | Why | Where |
|------|-----|-------|
| **Add CI** | There is no pipeline; nothing gates tests/lint/type/security on PRs. | Add a workflow running `make check-all` + `make test` (+ the sibling packages) as required checks. |
| **Extend coverage to all packages + a threshold** | Coverage is `[tool.coverage.run] source = ["penthound"]` only; the two sibling wheel packages (`venery`/`lymer`) have top-level tests but are unmeasured, and core runtime (`docker_runtime`, `tool_server`, terminal/python/browser/proxy tools) is largely untested. | `pyproject.toml` — widen the coverage `source`, add `--cov-fail-under`; add tests for the module APIs and the runtime. |
| **Frontend build + tests in CI** | The SPA has only two Vitest files and no linter, yet it ships in the control-plane image. | Extend the Vitest suite, add ESLint; build `web/` in CI. |
| **Lint/type/security all packages** | `make lint`/`type-check`/`security` scope to `penthound/` only. | Extend the Make targets to the three packages. |
| **Smoke e2e** | No test boots the container or runs a scan against a known-vulnerable app. | Add a Docker-Compose smoke test. |
| **Secret/image scanning** | Ironic gap for a security product; also the cheapest insurance for the P0 "keep secrets out of Git" item. | Add gitleaks + Trivy image scan in CI. |

---

## P3 — Engine robustness & cost

| Item | Why | Where |
|------|-----|-------|
| **Cost budget + quotas** | Token/cost are tracked but never enforced; the only stop is the flat 300-iteration cap. | Wire `collect_llm_stats` to a per-scan budget stop; add max-concurrent-scans / max-sub-agents / max-wall-clock. |
| **Resume without a live sandbox** | Scans resume from a checkpoint after a restart only if their sandbox is still running; otherwise they are marked failed. | `penthound/web/services/scan_manager.py` — recreate the sandbox and restore its workspace on resume. |
| **Hard kill-switch** | Stopping is cooperative (daemon threads, no forced teardown); a wedged sub-agent can't be force-killed. | Add forced cancellation / timeouts at the thread/sandbox boundary. |
| **PoC-verify benchmark** | PoC re-execution is the only verification and silently skips when the sandbox is down; there is no ground-truth measure of precision/recall. | Add a vulnerable-lab benchmark and a verification quality gate. |
| **Harden agent-graph locking** | Some cross-agent reads/mutations happen outside the `RLock`. | `penthound/agents/`, `penthound/tools/agents_graph/`. |

---

## P4 — Operability at scale

| Item | Why | Where |
|------|-----|-------|
| **Multi-replica support** | Scans + the EventBus are in-memory and artifacts are on a local PVC; a second replica can't see or stream another's scan. | Shared scan registry + pub/sub event bus + shared artifact storage (S3/GCS). |
| **Shared store for concurrency** | SQLite is single-file/single-node. | Optional Postgres backend behind the store interface. |
| **Observability** | Telemetry is off by default and the K8s deploy ships no exporter/metrics/dashboards. | Structured metrics (active scans, tokens/cost, sandbox latency, tool failure rates), SLOs, alerts. |
| **Run-artifact retention** | `penthound_runs/` grows unbounded. | Retention/quota + pruning. |

---

## P5 — Coverage & finishing modules

| Item | Why | Where |
|------|-----|-------|
| **Lymer depth** | Single-shot STRIDE by default; the staged pipeline is off unless enabled, and predicted→confirmed correlation runs only when findings are synced. | Turn on the staged pipeline once evaluated; add attack-tree exports; sync automatically when a scan completes. |
| **Richer reports** | Markdown + DefectDojo + SARIF/CSV today. | PDF / attack-path exports; CI/PR integration; Slack/ticketing hooks. |

---

## Quick wins (low effort, high signal)

1. Restrict CORS and bind to localhost until auth is configured (P0).
2. Add gitleaks (pre-commit + CI) so secrets can't regress into Git (P0/P2).
3. Reuse the `Literal` enums in `venery/api.py` (P1).
4. Wrap each `sync-findings` snapshot-replace in a transaction (P1).
5. Add a CI workflow that runs `make test` + `make check-all` (P2).

> **Sequencing rationale:** safety and data integrity (P0–P1) gate any real or
> shared deployment; engineering discipline (P2) protects the rest; engine,
> operability, and coverage (P3–P5) build on a trustworthy base. Don't add module
> capability ahead of P0/P1.
