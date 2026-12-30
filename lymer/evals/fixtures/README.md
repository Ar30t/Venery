# Lymer eval fixtures

Captured model outputs that let the eval scorer run **deterministically in CI**,
without a live LLM. Each fixture is a serialized `ThreatModelResult` named
`<slug(case.name)>.json` (e.g. `public-jwt-api-over-postgres.json`) for the
matching case in [`../cases.json`](../cases.json).

## Workflow

1. **Capture** (one-time, and whenever the prompt/model/cases change), with an
   LLM configured (`PENTHOUND_LLM` + `LLM_API_KEY`):

   ```sh
   make eval-capture
   ```

   This runs every case through the live model, writes a fixture here, and
   regenerates [`../baseline.json`](../baseline.json) from the scores.

2. **Review** the diff — fixtures + baseline are committed so the gate is
   reviewable and reproducible.

3. **Gate** — `make eval-replay` replays these fixtures and fails if any case
   regresses below the baseline (recall/precision) or has a severity
   inconsistency / out-of-band threat count.

Until fixtures are captured, the replay gate test skips cleanly, so the suite
stays green. The live `make eval` run remains the source of truth for new
fixtures.
