# Venery Security — Documentation

Venery Security is a single FastAPI service (package `penthound-agent`, entrypoint
`penthound-web`) that serves a React SPA and a set of application-security modules
that share one **Asset/Finding store** and a single **posture score**.

These docs are generated from the source code. They describe **what the code
actually does today** — where a capability is partial, stubbed, or not wired up,
that is called out explicitly.

## Start here

- **[Project document](project-document.md)** — the PRD-style overview in plain
  language: problem statement, scope, out-of-scope items, and the approach.
- **[Getting started](getting-started.md)** — install, configure an LLM, run the
  server, run your first threat model and scan.
- **[Architecture](architecture.md)** — how the service, modules, shared store,
  agents, and sandbox fit together, and how data flows between them.

## Reference

| Doc | Covers |
|-----|--------|
| [Penthound pentest engine](penthound.md) | Agent loop, sub-agents & agent graph, LLM layer, tool catalog, skills, sandbox runtime, scan lifecycle, PoC verification, rerun/retest. |
| [Modules](modules.md) | Lymer — what it does, its inputs, outputs, and endpoints. |
| [Shared store & posture](shared-store.md) | The `Asset`/`Finding` model, the SQLite store, the posture score formula, and the correlation logic. |
| [Integrations](integrations.md) | LLM, DefectDojo, and telemetry — auth methods and endpoints used. |
| [Configuration](configuration.md) | Every environment variable and config key, the `Config` precedence model, and secret handling. |
| [HTTP & WebSocket API](api.md) | REST routes plus the scan WebSocket stream, request/response shapes. |
| [Web UI](web-ui.md) | The React app — routes, the module shell, and what each page does. |
| [Operations](operations.md) | Running the service, run artifacts on disk, container images, Kubernetes deployment, security posture, troubleshooting. |
| [Development](development.md) | Dev install, build, tests, lint/type/security tooling, Makefile targets. |
| [Roadmap](roadmap.md) | Prioritized improvements, grounded in the current code. |

## Conventions

- **Findings** carry a `source` (which module produced them), a `severity`, and a
  `status`. The status lifecycle is `predicted → open → confirmed / refuted →
  mitigated / fixed`. See [shared-store.md](shared-store.md).
- **Snapshot-replace**: each module that persists findings replaces its entire
  prior set for an asset on every sync (it never accumulates stale findings).
- **Secrets** are never returned by the API; the config endpoint exposes them only
  as `has_*` booleans. See [configuration.md](configuration.md).
