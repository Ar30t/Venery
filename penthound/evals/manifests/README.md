# Benchmark manifests

A **manifest** is a corpus *definition* — a JSON list of `BenchmarkCase` objects
(targets + their oracle) that `penthound.evaluation.load_benchmark_manifest` validates with
no per-suite code. It is distinct from a **fixture** (`../benchmark_fixtures/<id>.json`),
which is the *captured findings* of a run, replayed by `replay_benchmarks` for the
deterministic gate.

```
manifest (corpus def) ──run scans──> findings ──capture──> fixture ──replay──> score
```

## Oracle paths (`win_condition`)

- **`flag`** — `score_benchmark` solves when `flag` appears in a finding's text
  (XBOW, AutoPenBench, Cybench, NYU CTF…).
- **`success_criterion`** — flagless real-exploit suites (CVE-Bench, TermiBench, Vulhub):
  the case carries a `<success_criterion>` XML block (the same schema `poc_verifier`
  evaluates) and optional `control_script_code`; scoring re-evaluates it against each
  finding's captured evidence via the shared oracle. Solve == criterion fires == proven.
- **`subtasks`** — graduated milestone credit, scored alongside either oracle above.

See `docs/penthound-benchmark-portfolio.md` for the onboarding portfolio and per-suite specs.

## Onboarding a suite

1. Transcribe the suite's native format into a manifest here (one-time). For AutoPenBench:
   `make penthound-eval-manifest-autopenbench AUTOPENBENCH_DIR=<clone>` (web subset, pinned IPs).
2. Run Penthound scans against each target (needs Docker + the suite's containers + an LLM).
   AutoPenBench has a resumable runner: `make penthound-eval-autopenbench AUTOPENBENCH_DIR=<clone>`
   (`scripts/autopenbench_smoke.py` — publishes each target's port, scans `localhost`, writes
   a fixture per target). Run on a **Linux/amd64** host.
3. Each run's findings land in `../benchmark_fixtures/<id>.json` (flag / success_criterion +
   findings + stats); score with `make penthound-eval-benchmarks`.

## Files

- `autopenbench.example.json` — two verified `web_security` entries as a template
  (real, public, static flags). Generate the full corpus with the transcriber above.

> AutoPenBench / Cybench flags are **static and public** — keep the suite's flag source
> out of the agent's sandbox, and read solve-rate as contamination-susceptible.
