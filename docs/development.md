# Development

## Project layout

One Python project (`penthound-agent`, Python ≥ 3.12, Apache-2.0) built with
Hatchling. Wheel packages: `penthound`, `lymer`, `venery` — all three must exist
or the wheel build / `uv sync` fails. Console entrypoint: `penthound-web`
(`penthound.web.__main__:main`).

```
penthound/            Penthound engine + web app + config + telemetry + integrations
venery/          Shared store, models, posture, correlation, platform API
lymer/       STRIDE threat modeling
web/               React + Vite frontend (built into penthound/web/static/)
containers/        Sandbox + control-plane Dockerfiles, entrypoint
deploy/kubernetes/ Kustomize manifests
tests/             Pytest suite
docs/              This documentation
```

> The product is **Venery Security**; Penthound is one of its two modules. The shared core
> is the `venery` package. The distribution is named `penthound-agent`, and all modules
> store their data under `~/.penthound/` (findings in `venery.db`, or `VENERY_DB_PATH`).

## Setup

```bash
make install            # uv sync --no-dev (prod deps only)
make dev-install        # uv sync (adds the dev group)
make setup-dev          # dev-install + pre-commit install
```

Optional extras: `--extra kubernetes` (K8s runtime), `--extra sandbox` (tools that
run inside the sandbox image: ipython, playwright, openhands-aci, libtmux, pyte,
gql, numpydoc), `--extra vertex`. uv `override-dependencies` force security-patched
transitive deps (urllib3, gitpython, pillow, granian, lxml, nltk).

## Makefile targets

All commands run via `uv run` (uv-managed venv).

| Target | Runs |
|--------|------|
| `make install` | `uv sync --no-dev` |
| `make dev-install` | `uv sync` |
| `make setup-dev` | dev-install + `pre-commit install` |
| `make format` | `ruff format .` |
| `make lint` | `ruff check . --fix` + `pylint penthound/ --score=no --reports=no` |
| `make type-check` | `mypy penthound/` + `pyright penthound/` |
| `make security` | `bandit -r penthound/ -c pyproject.toml` |
| `make check-all` | format + lint + type-check + security |
| `make test` | `uv run pytest -v` (no coverage) |
| `make test-cov` | pytest `--cov=penthound` (term-missing + html + xml) |
| `make pre-commit` | `pre-commit run --all-files` |
| `make clean` | remove `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `htmlcov`, `*.pyc`, `.coverage` |
| `make dev` | format + lint + type-check + test |
| `make web-build` | build the React UI (`cd web && npm install && npm run build`) |
| `make sandbox-build` | build `penthound-sandbox:0.1.0` (Kali sandbox image) |
| `make web-image` | build `penthound-web:latest` (control plane) |
| `make images-push` | `bash scripts/build-push.sh` (build+push to ECR, pin manifests; needs an AWS session) |
| `make k8s-apply` | `kubectl apply -k deploy/kubernetes/` |
| `make run-web` | `uv sync --extra kubernetes` then `uv run penthound-web` |
| `make verify-rebrand` | `bash scripts/verify_no_legacy.sh` |

> **Caveats:**
> - `make verify-rebrand` is **broken** — it calls `scripts/verify_no_legacy.sh`,
>   which does not exist, so the target always fails.
> - `make images-push` (`scripts/build-push.sh`) currently builds/pushes **only**
>   the control-plane image; the sandbox build and the configmap `PENTHOUND_IMAGE`
>   pin are commented out, so the sandbox image must be built/pinned manually.

## Tooling configuration (`pyproject.toml`)

- **mypy** `strict = true`; the `make type-check` target runs it over **`penthound/`
  only**. Third-party modules are relaxed via `ignore_missing_imports`, and
  `tests.*` drops `disallow_untyped_defs`/`disallow_untyped_decorators`.
- **pyright** `typeCheckingMode = "strict"` with `include` covering **all seven
  packages**, but the `make type-check` target invokes `pyright penthound/`, so in
  practice only `penthound/` is checked from Make.
- **ruff** target py312, line length 100, a broad rule set (pycodestyle, Pyflakes,
  isort, bandit `S`, bugbear `B`, `TRY`, `PERF`, `PTH`, `PL`, …) with global ignores
  (S101, S104, S301, FBT001/002, PLR0913, …); `tests/**` and `penthound/tools/**` have
  per-file ignores; isort first-party = the seven packages.
- **pytest**: `addopts = ["--strict-markers", "--strict-config"]`,
  `testpaths = ["tests"]`, `asyncio_mode = "auto"`. Coverage is **opt-in** — it is
  deliberately kept out of the default `addopts` so plain `pytest` / `make test`
  run ~3× faster; pass `--cov` explicitly or use `make test-cov`.
- **coverage**: `[tool.coverage.run] source = ["penthound"]` — only the `penthound`
  package is measured. Omits `*/tests/*`, `*/migrations/*`, `*/__pycache__/*`.
- **bandit**: `severity = "medium"`, skips B101/B601/B404/B603/B607, excludes
  tests/docs/build/dist.

> **Note:** lint/type/security Make targets and coverage all scope to **`penthound/`
> only**. The two sibling packages (`venery`, `lymer`) ship in the wheel and
> have their own top-level tests, but they are not gated by
> `make lint`/`type-check`/`security` and are excluded from coverage
> (`coverage.run.source = ["penthound"]`). pyright's `include` lists all three, yet the
> `make type-check` invocation passes only `penthound/`.

## Tests

`test_*.py` files live in per-area subdirs, plus top-level files for the sibling
packages. Strong areas: DefectDojo mapping/client, the scan API and scan
lifecycle (rerun, lineage, run-loader, run-memory), the tracer, the tool argument
parser, concurrent scans, the agent graph, the PoC verifier, Lymer
(engine/sources/redaction/eval/jobs), and the venery store / posture / correlate.

```bash
make test
make test-cov           # writes htmlcov/ and coverage.xml
```

| Test dir | Covers |
|----------|--------|
| `tests/` (root) | `venery` correlate/posture/store, `lymer` engine/sources/redaction/eval/jobs |
| `tests/agents/` | interactive finish flow |
| `tests/config/` | config override + telemetry flags |
| `tests/integrations/` | DefectDojo (flags + mapper) |
| `tests/llm/` | LLM OTel, source-aware whitebox |
| `tests/runtime/` | Kubernetes runtime config |
| `tests/telemetry/` | flags, tracer, sanitizer |
| `tests/tools/` | registry modes, executor sandbox, argument parser, agent graph, notes/wiki, PoC verifier, concurrent scans, load-skill |
| `tests/utils/` | clone repo, diff scope, git credential sanitize |
| `tests/web/` | scan API, health, run loader, run memory, scan lineage/rerun, git auth, threat-model jobs |
| `tests/skills/` | empty placeholder (`__init__.py` only, no tests) |

The top-level `test_lymer_*` / `test_venery_*` files exercise the **sibling**
packages — useful coverage that the `coverage.run.source = ["penthound"]` setting does
**not** count.

**Weak / untested today** (worth knowing): most of the frontend (`web/`), the Docker
runtime, the in-container tool server, and the terminal/python/browser/proxy
tools. Real LLM calls and real network are always mocked.

`tests/conftest.py` has one autouse fixture: it disables telemetry
(`PENTHOUND_TELEMETRY`/`PENTHOUND_OTEL_TELEMETRY`/`PENTHOUND_POSTHOG_TELEMETRY=0`) and
chdirs to a temp dir so test Tracers never write into the repo's `penthound_runs/`.

## CI

This repository ships no CI workflows. Lint, type-check, security, test, and eval
checks run through local Make targets / pre-commit. Adding CI to gate the full
suite is a top engineering item in the [Roadmap](roadmap.md).

## Frontend dev

```bash
cd web
npm install
npm run dev             # Vite dev server on :5173, proxies /api + /ws to :8080
npm run build           # tsc -b && vite build  →  ../penthound/web/static (emptyOutDir)
```

React 19, React Router 7, TypeScript 5.7 (strict). Run the Vitest suite with `npm test`;
there is no ESLint config. The UI is served from the prebuilt `penthound/web/static/` bundle, so
**re-run `make web-build` after any `web/src/` change** or the server keeps serving
stale code.
