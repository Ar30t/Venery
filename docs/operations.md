# Operations & deployment

How to run Venery Security, what it writes to disk, how the container images and
Kubernetes manifests are built, its security posture, and how to troubleshoot.

> The Python package is still `penthound-agent` and the Kubernetes objects are named
> `penthound-*`; the product was rebranded **Venery** and Penthound is one module of six.
> Don't be surprised by the mixed naming.

## Running the service

The console script `penthound-web` (`penthound.web.__main__:main`) calls `apply_saved_config()`
to re-apply persisted config from `~/.penthound/cli-config.json` (real env vars still win),
then — if `PENTHOUND_DATA_DIR` is set — `os.chdir`es to it so all relative artifact paths
(including `penthound_runs/` and `~/.penthound`) resolve there, and finally runs uvicorn on
`penthound.web.app:app`.

```bash
make run-web                  # uv sync --extra kubernetes; uv run penthound-web
# PENTHOUND_WEB_HOST (default 0.0.0.0) / PENTHOUND_WEB_PORT (default 8080)
# PENTHOUND_WEB_RELOAD (1/true/yes) / PENTHOUND_DATA_DIR
```

(`run-web` is missing from the Makefile `.PHONY` list, so it can collide with a file of
that name — harmless today.)

Health:

- `GET /api/health` — liveness (always 200).
- `GET /api/health/ready` — readiness; verifies the runtime backend (Docker reachable
  or Kubernetes config resolvable) and that `PENTHOUND_LLM` is set (503 otherwise).

## Runtime backends

`PENTHOUND_RUNTIME_BACKEND` selects how Penthound sandboxes run:

- **`docker`** (default) — one shared container per scan (`penthound-scan-<scan_id>`);
  needs a reachable Docker daemon and the `PENTHOUND_IMAGE` (default
  `penthound-sandbox:0.1.0`) present locally.
- **`kubernetes`** — one Pod + Service per scan; needs the `kubernetes` extra,
  `PENTHOUND_K8S_*` config, and RBAC for pods/services/`pods/exec`.

See [penthound.md — sandbox runtime](penthound.md#sandbox-runtime-penthoundruntime) and
[configuration.md](configuration.md).

## Run artifacts on disk

Each scan writes to `penthound_runs/<run-name>/` (relative to cwd, i.e. `PENTHOUND_DATA_DIR`).
The run name doubles as the `scan_id`.

| File / dir | Contents |
|------------|----------|
| `scan_events.jsonl` | Web-envelope event log; backs the WebSocket history replay. |
| `events.jsonl` | Telemetry event log + local OTLP spans (written only when OTel telemetry is enabled; the Tracer skips it otherwise). |
| `run_metadata.json` | `run_metadata` + `scan_config` + `stats` (+ any `defectdojo_errors`). |
| `agents_snapshot.json` | The agent graph (`{agents: {id: {...}}}`). |
| `vulnerabilities/vuln-NNNN.md` | One markdown per finding (id `vuln-NNNN`) — metadata (incl. `Verified:`), description, impact, technical analysis, PoC, code analysis, remediation, and a "PoC Verification Evidence" section. |
| `vulnerabilities.csv` | Index (`id,title,severity,timestamp,file`). |
| `penetration_test_report.md` | Final report (written when the scan finishes). |
| `prior_findings_snapshot.json` / `prior_validations.json` | Rerun-only. |
| `notes/`, `wiki/`, `prior_findings/`, `run_memory.json` | Rerun memory copied from the parent (notes, wiki pages, prior reports). |

> The local event log is `events.jsonl`, not `scan_events.jsonl` — the two are distinct:
> `scan_events.jsonl` is the web envelope log, `events.jsonl` is the Tracer/telemetry log.

Completed scans are re-read from these files by the run loader when they are no
longer in memory. There is **no retention/quota** on `penthound_runs/` — prune it
yourself.

The shared findings store is a separate SQLite file at `VENERY_DB_PATH` (default
`~/.penthound/venery.db`).

## Container images

Two build artifacts, both from `containers/`:

### Sandbox (`Dockerfile`) — `make sandbox-build`

- Base `kalilinux/kali-rolling`. Bundles a large security toolset: nmap, nuclei,
  sqlmap, ffuf, wpscan, subfinder/naabu/httpx/katana, semgrep, bandit, trivy,
  trufflehog, gitleaks, ZAP, wapiti, a full Chromium/Playwright stack, and the
  Caido CLI proxy. Generates and trusts a self-signed CA.
- Runs as user `pentester` (with passwordless sudo). `ENV PENTHOUND_SANDBOX_MODE=true`.
- `docker-entrypoint.sh` starts the Caido proxy on `:48080`, wires system-wide
  HTTP(S) proxy env through it, then starts the tool server on `:48081`.
- Default tag `penthound-sandbox:0.1.0` (matches the `PENTHOUND_IMAGE` default).

### Control plane (`Dockerfile`, repo root) — `make web-image`

- Multi-stage: a `node:22` stage builds the SPA; a `python:3.12-slim` runtime stage
  `uv sync`s with the `kubernetes` extra and copies the built SPA into
  `penthound/web/static/`. It copies **all three** wheel packages (`penthound`, `lymer`,
  `venery`) — missing any breaks router imports.
- Runs as **non-root** (`USER 65534:65534`), `EXPOSE 8080`, and has a
  `HEALTHCHECK` against `/api/health`. Defaults `PENTHOUND_RUNTIME_BACKEND=kubernetes`,
  `HOME=/data`. CMD invokes `.venv/bin/penthound-web` directly (not `uv run`, to avoid
  re-sync/PyPI egress on startup).
- Default tag `penthound-web:latest`.

### Pushing to ECR — `make images-push`

`scripts/build-push.sh` (needs an active AWS session, plus `AWS_REGION` and `ECR_ACCOUNT`) builds for `linux/amd64`, pushes
to ECR (`123456789012.dkr.ecr.us-east-1.amazonaws.com/penthound`), and pins the
manifests. **Caveat:** despite its header, the script currently builds/pushes **only
the control-plane image** — the sandbox `docker buildx build` and the configmap
`PENTHOUND_IMAGE` `sed`-pin are both commented out. It rewrites only the `penthound:web-<sha>`
tag in `deployment.yaml`; the sandbox image must be built and pinned in `configmap.yaml`
**manually** (the committed `PENTHOUND_IMAGE` is therefore likely stale).

## Kubernetes deployment

`deploy/kubernetes/` is a kustomize bundle (`kubectl apply -k deploy/kubernetes/`,
or `make k8s-apply`) in namespace **`venery`**:

| Manifest | Defines |
|----------|---------|
| `namespace.yaml` | Namespace `venery`, Pod Security `enforce/warn/audit = privileged` (sandbox pods need NET_ADMIN/NET_RAW, which baseline/restricted forbid). |
| `deployment.yaml` | `penthound-web`, 1 replica, non-root (`runAsUser/Group/fsGroup=65534`), image pinned to an immutable `penthound:web-<sha>` tag, probes on `/api/health` and `/api/health/ready`, requests 250m/512Mi & limits 2cpu/2Gi, `/data` PVC mount. |
| `service.yaml` | ClusterIP on `:8080`. |
| `ingress.yaml` | Traefik Ingress (`ingressClassName: traefik`), host `venery.dev.example.com`, TLS secret `penthound-web-tls`. Basic-auth annotations are present but **commented out** — and they are `nginx.ingress.*` annotations, which Traefik ignores anyway. |
| `configmap.yaml` | Non-secret env: `PENTHOUND_RUNTIME_BACKEND=kubernetes`, `PENTHOUND_IMAGE` (sandbox image, pinned manually), `PENTHOUND_K8S_NAMESPACE=venery`, `PENTHOUND_K8S_SANDBOX_SERVICE_ACCOUNT=penthound-sandbox`, `PENTHOUND_DATA_DIR=/data`, sandbox timeouts (exec 120 / connect 100), `PENTHOUND_DISABLE_BROWSER=false`, DefectDojo disabled. |
| `secret.example.yaml` | **Template only** — not in `kustomization.yaml`. Keys `PENTHOUND_LLM`, `LLM_API_KEY`, `PENTHOUND_GIT_PAT` (optional: DefectDojo / Perplexity). All values are `REPLACE_ME`. Create the real `penthound-web` Secret **out-of-band**. |
| `serviceaccount.yaml` | SAs `penthound-web` (control plane) and `penthound-sandbox` (per-scan pods). |
| `rbac.yaml` | Namespaced Role letting the web SA manage pods/services and `pods/exec`. |
| `networkpolicy.yaml` | Web ↔ sandbox traffic scoped to `:48080/:48081`, plus web egress to DNS and `0.0.0.0/0:443,80` (EKS API server + LLM/integrations); **sandbox egress is unrestricted** (`egress: - {}`). |
| `pvc.yaml` | 20Gi RWO volume (storageClass `efs-sc`) for `/data`. RWO single-attach drives the single-replica assumption. |

The `Secret` is deliberately **excluded** from the kustomization — create it out-of-band,
e.g.:

```bash
kubectl -n venery create secret generic penthound-web \
  --from-literal=PENTHOUND_LLM='<litellm-model-id>' \
  --from-literal=LLM_API_KEY='<llm-api-key>' \
  --from-literal=PENTHOUND_GIT_PAT='<git-pat>'
```

`make verify-rebrand` is **broken** — it calls `scripts/verify_no_legacy.sh`, which does
not exist, so the target will fail.

## Security posture

This is a security tool; treat its own posture seriously.

- **Authentication is off until you configure it.** With no OIDC provider and no API
  key set, every caller is a full local admin: anyone who can reach the port can start
  scans (which spend LLM budget and spawn sandboxes), read/delete findings, and write
  config (which includes secrets). The server binds `0.0.0.0` by default, so set
  `PENTHOUND_WEB_HOST=127.0.0.1` for local use.
- **Turn it on before sharing.** Set `PENTHOUND_ADMIN_API_KEY`, or an OIDC issuer and
  client id (see [Configuration](configuration.md#access-control)). API routes then
  return `401` without a valid credential and `403` without the required capability;
  only the health checks, the SPA files, the sign-in metadata and the generated API
  reference (`/docs`, `/redoc`, `/openapi.json`) stay public. Manage roles and API keys
  under **Settings → Access**.
- **Audit log.** Once auth is on, every state-changing request and every denial is
  logged to stdout and `audit/audit.jsonl` (under `PENTHOUND_DATA_DIR` if set), and
  shown under **Settings → Access**. Request bodies are never logged.
- **Repository and local targets are restricted.** Repositories must be `http(s)` or
  `git@host:…` URLs. The Git PAT goes only to `PENTHOUND_GIT_HOSTS`, and any other host
  must resolve to a public address. Local directories can't be scanned until you set
  `PENTHOUND_LOCAL_CODE_ROOT`; keep credentials out of that directory, because its
  contents are copied into the sandbox. See [Configuration](configuration.md).
- **CORS is permissive**: `allow_origins=["*"]` with `allow_credentials=True`.
  Terminate TLS at the ingress and keep the service on a trusted network. The shipped
  Ingress basic-auth annotations are commented out *and* nginx-flavoured on a Traefik
  ingress, so they provide nothing.
- **Secrets are out-of-band, by design.** No `secret.yaml` is committed; only
  `secret.example.yaml` (a `REPLACE_ME` template excluded from kustomize). Create the
  `penthound-web` Secret yourself (or via a sealed/external secret) and never commit real
  values. Config persisted via `PUT /api/config` lands in `~/.penthound/cli-config.json`
  (chmod 0600) and `GET /api/config` returns secrets only as `has_*` booleans.
- **Sandbox egress is broad.** The sandbox containers/pods get `NET_ADMIN`/`NET_RAW`
  and unrestricted egress (`egress: - {}`); scope is enforced in the agent prompt, not
  the network. Run on an isolated network segment and constrain egress where you can.
- **Single-node assumptions.** Scans and the event bus are in-memory and run
  artifacts are on a local RWO filesystem; multi-replica behind a normal load balancer
  will break streaming and scan control without sticky sessions and shared storage.

## Troubleshooting

| Symptom | Check |
|---------|-------|
| `/api/health/ready` returns 503 | `PENTHOUND_LLM` unset, or Docker not reachable / Kubernetes config unresolvable. |
| Scan fails immediately | LLM warm-up failed — verify `PENTHOUND_LLM` / `LLM_API_KEY` / `LLM_API_BASE`. |
| Findings show `Verified: false`, status `skipped` | The sandbox wasn't available at report time — PoC verification was skipped. |
| WebSocket shows no live events | Confirm the scan is active and the client reached the owning replica (single-node). |
| Ingress 404 / TLS not matching | The rule host and the TLS host differ; make them the same. |
| Sandbox image not found in k8s | `PENTHOUND_IMAGE` in `configmap.yaml` is pinned manually (build-push doesn't update it) — build/push the sandbox image and re-pin. |
| No telemetry / no `events.jsonl` | Telemetry resolves to off by default (`PENTHOUND_TELEMETRY` class default `"0"`); enable it, and for remote export set both `TRACELOOP_BASE_URL` and `TRACELOOP_API_KEY`. |
| Browser tool unavailable | `PENTHOUND_DISABLE_BROWSER` is truthy, or the sandbox image lacks the browser stack. |
| `make verify-rebrand` fails | The target references a missing `scripts/verify_no_legacy.sh`. |
