# Venery Security

**Venery Security** is a unified application-security platform. It models threats
and attacks targets — then rolls everything into one **findings store** and a single
**posture score** you can see in **Reports**.

It ships as a single FastAPI service that serves a React single-page app and a set
of cooperating modules:

| Module | What it does | Writes findings? |
|--------|--------------|------------------|
| **Penthound** | Autonomous AI penetration testing — LLM agents run in an isolated Kali sandbox (Docker or Kubernetes), find vulnerabilities, write proof-of-concept scripts, and re-execute them for verification. | `source=penthound` (on demand, via sync) + DefectDojo export |
| **Lymer** | LLM-driven STRIDE threat modeling from a description, a GitHub repo/file, a Confluence page, or a PRD PDF. | `source=lymer`, `status=predicted` |
| **Venery core** | Shared SQLite **Asset/Finding store**, the **posture score**, and predicted→confirmed **correlation**. | — |

Every module's findings appear in **Reports**, count toward the posture score, and get
status management for free.

## Quick start

```bash
uv sync                      # install (Python >= 3.12)
make web-build               # build the React UI into penthound/web/static
make sandbox-build           # build the Kali sandbox image (Penthound)

export PENTHOUND_LLM="openai/gpt-4o"     # any LiteLLM model id
export LLM_API_KEY="your-api-key"

make run-web                 # start the server (uv run penthound-web)
```

Open **http://localhost:8080**.

The UI works module-by-module. Penthound scanning additionally needs a runtime
backend (Docker by default — see [Getting started](docs/getting-started.md)). The
other modules just need their respective integration credentials configured in
**Settings**.

## Documentation

| Topic | Link |
|-------|------|
| Project document (problem, scope, approach) | [docs/project-document.md](docs/project-document.md) |
| Getting started | [docs/getting-started.md](docs/getting-started.md) |
| Architecture | [docs/architecture.md](docs/architecture.md) |
| Penthound pentest engine | [docs/penthound.md](docs/penthound.md) |
| Lymer module | [docs/modules.md](docs/modules.md) |
| Shared store, posture & correlation | [docs/shared-store.md](docs/shared-store.md) |
| Integrations (LLM, DefectDojo, telemetry) | [docs/integrations.md](docs/integrations.md) |
| Configuration reference | [docs/configuration.md](docs/configuration.md) |
| HTTP & WebSocket API | [docs/api.md](docs/api.md) |
| Web UI | [docs/web-ui.md](docs/web-ui.md) |
| Operations & deployment | [docs/operations.md](docs/operations.md) |
| Development | [docs/development.md](docs/development.md) |
| Roadmap | [docs/roadmap.md](docs/roadmap.md) |

Full index: **[docs/README.md](docs/README.md)**.

## Security note

The control plane has **built-in authentication and authorization**: app-native
**OIDC / SSO** (Authorization Code + PKCE) or **API keys**, **capability-based RBAC**
with admin-customizable module/role mappings, single-use WebSocket tickets, and a
structured **audit trail** (stdout + an in-app view). Configure it under
**Settings → Access**.

Enforcement is **optional-until-configured**: until you set an OIDC issuer or an API
key, the app runs open as a local admin (so fresh/dev instances work with zero setup),
then locks down once either is configured. It still ships with permissive CORS
(`allow_origins=["*"]`) and starts scans that spend LLM budget and spawn sandboxes — so
for any shared or production use, **configure auth first, terminate TLS at the ingress,
and keep it on a trusted network.** See [Operations](docs/operations.md#security-posture).

## Package & license

- Package: `penthound-agent` (`pyproject.toml`); console entrypoint `penthound-web`.
- License: Apache-2.0 — see [LICENSE](LICENSE). Upstream attribution: [NOTICE.md](NOTICE.md).
