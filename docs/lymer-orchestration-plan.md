# Lymer — staged-orchestration plan

How the STRIDE engine (`lymer/`) evolves from a single monolithic LLM call into a
staged, fan-out **orchestration** pipeline — without a rewrite. Companion to
[`lymer-plan.md`](lymer-plan.md) (the maturity roadmap whose 5 phases already
shipped); this doc covers the *next* tier: closing the feedback edges the deterministic
engine already measures but doesn't yet act on.

Origin: an orchestration design review + a cross-pollination pass against an external,
field-informed threat-modeling design.

## Why

Today `model_threats()` is **one** LLM call ([engine.py](../lymer/engine.py)) that
must simultaneously decompose the system, enumerate six STRIDE categories per element,
rate likelihood/impact, chain attack paths, and tag standards. Attention spreads thin →
a recall ceiling. Meanwhile the engine *computes* its own weaknesses (`coverage_gaps`,
`ungrounded_threats`, boundary crossings) but never feeds them back — into a second pass,
into severity, or into Penthound. This plan closes those edges.

## Invariants (the spine — every phase obeys these)

1. **The seam is sacred.** `_normalize → _dedupe_threats → _enrich → sort`
   (`engine.py`) is never modified; every phase only changes how the `data` dict arriving
   at the `_extract_json` seam is produced.
2. **Flag-OFF is byte-identical to the prior phase.** Every generation/severity change is
   a `Config` flag defaulting OFF; `main` and CI always exercise the current path.
3. **The CI replay gate stays green every phase** (`LYMER_REQUIRE_FIXTURES=1`); each
   flag-ON behavior gets its own committed baseline captured *before* it defaults on.
4. **Backward-compat.** New schema fields are optional/empty-default; old persisted
   snapshots load unchanged; no migration.
5. **Severity stays consistent by construction** — grounding modulates the *input* impact
   through `risk_from_matrix`, never the output, so `inconsistent_severities == 0` holds.
6. **`stable_id` inputs are frozen** across phases — and *measured* (P0 id-churn metric).

## Phases

| Phase | Theme | Status |
|---|---|---|
| **P0** | Foundation: byte-identical seam + additive schema + eval/variance harness | **Shipped** (`v0.3.4`: `d3b564c`, `00f9323`) |
| **—** | `retired-pending-review` lifecycle (silent-data-loss fix; standalone) | **Shipped** (`v0.3.4`: `d0c6c33`) |
| **P1** | Cheapest orchestration: additive CRITIQUE / gap-fill 2nd pass | Planned |
| **P2** | Deterministic grounding: N/A cap + consequence-class + grounded severity | Planned |
| **P3** | Staged pipeline core: DECOMPOSE → parallel per-boundary ENUMERATE → final chaining | Planned |
| **P4** | Close the Penthound loop by `stable_id` + prompt-injection delimiting | **Shipped** (`v0.3.4`: P4a store-hydration, P4b seed stamping, flag-gated delimiting) |
| **P5** | Grounding capstone: evidence citations + self-consistency + telemetry | **Shipped** (`v0.3.4`: evidence anchor-validation core; producer/self-consistency/telemetry/export deferred) |

### P0 — Foundation *(shipped)*

Two commits. **Commit 1** (`d3b564c`): byte-identical seam refactor — `model_threats`'s
LLM-call machinery extracted into `_single_call` + `_build_call_args(..., model=None)`
(the `model` override future-proofs per-stage calls); the default path reproduces the
prior args exactly, proven by a `_build_call_args` byte-identity test. **Commit 2**
(`00f9323`): additive schema (`ThreatModelResult.stage_stats: dict[str,float]`,
`Component.data_classification`, `Evidence`/`Threat.evidence` with coerce-or-drop
sanitization) + eval harness (`compare_baselines` A/B + `make eval-ab`; `_load_baseline`
accepting legacy list **and** `{_meta,cases}`; `run_variance` + `id_stability`
+ `make eval-variance`; `injection_canary`/`canary_present` informational; the replay gate
honoring `LYMER_RECALL_TOL/PRECISION_TOL`).

**Deferred (needs a live LLM):** corpus expansion (`source_kind=code`/`prd` + adversarial)
+ `make eval-capture` to write fixtures and the `{_meta,cases}` baseline.

### P1 — Critique / gap-fill 2nd pass *(planned, deps: P0)*

The cheapest orchestration that proves the *stage → merged dict → `_normalize`* contract.
New `lymer/stages.py::critique_gaps()`: run the proven single call, `_normalize` for
coverage, feed the computed `gap` cells + "do-not-restate" titles into ONE additive
critique call, concat, re-`_normalize`. `_dedupe_threats` collapses restatements for free.
**Degrade-not-fail**: a critique timeout/error returns the pass-1 result. Behind
`penthound_lymer_critique_pass` (OFF); own `baseline.critique.json`.

Follow-on within P1 (not the first commit): critique *classifies*
(verified/theoretical) rather than only adds; per-cell `none-found`
attestation (distinguish "considered, empty" from "forgot"); count-conserving
strike log for silently-dropped candidates.

### P2 — Deterministic grounding *(planned, deps: P0)*

N/A gaming counter/cap (split structural vs model-declared `not_applicable`). **consequence-class dimension** — the sharpest port: STRIDE category (already a field) never
feeds severity today, so Info-Disclosure vs DoS on one component score identically; a
`CONSEQUENCE_CLASS` map modulates the *input* impact before the (symmetric) risk matrix,
combined with `data_classification` + `crosses_boundary`. Zero new user input; severity
stays a pure function so the eval invariant holds. Flag-gated; `baseline.grounded.json`;
benign-case tripwire.

### P3 — Staged pipeline core *(planned, deps: P1, P2)*

Split the system prompt into `DECOMPOSE_SYSTEM` + `ENUMERATE_SYSTEM`; orchestrate
decompose (one attempt) → parallel per-trust-boundary enumerate via `asyncio.gather` →
final chaining pass → unchanged `_normalize`. Hard-fixed in-phase: a **global module-level
`Semaphore`** shared across jobs (so N jobs × M boundaries can't exceed the cap);
`chain_attack_paths` over the *merged* register (paths survive fan-out); degradation
fallbacks (0-component → `_single_call`; 0-boundary → single enumerate over all
components); structured-JSON decompose output (second-order injection); byte-identical
`ENUMERATE_SYSTEM` for prompt caching; `model_quality['pipeline']` stamp + "pipeline
changed" banner on the first staged re-model. Optional `rag_seed` from the taxonomy
allowlists. **Honest caveat:** staged is likely *slower* for wide systems — justified by
coverage, not speed; stays OFF until the measured delta warrants it.

### P4 — Penthound loop + injection *(P4a + delimiting shipped; seed deferred)*

**P4a** (shipped, `v0.3.4`): hydrate `Finding.stable_id` from metadata in `_row_to_finding`
— activates `correlate.py`'s dormant deterministic tier for store-read findings (was always
`None`); tier-match debug logging; store→correlate hydration test. Also shipped:
**flag-gated `<UNTRUSTED_SOURCE>` delimiting** (`penthound_lymer_injection_delimit`, OFF)
applied to the raw source in the single call, decompose, and critique.

**P4b** (deferred, deps P3 + external contract): the structured Penthound seed
(`[{stable_id,title,component,stride}]`) through `validateInPenthound` → `NewScan` → `scans.py`,
so a confirmed finding carries the Lymer stable_id, + best-effort/keyword fallback.
**Critical constraint (found in P4a review):** the seed must **stamp the Lymer
`stable_id` onto the confirmed finding**, NOT rely on Penthound recomputing one — the two hash
bases differ (`lymer._stable_id` = `component|stride|title`; `penthound` tracer =
`title|endpoint|cwe`), so a recomputed id would never collide and the tier would stay
dormant even with the seed. Also deferred: unconditional delimiting after a live
recall-neutrality re-capture; promoting the P0 injection canary to zero-tolerance; the
optional jailbreak scrubber.

### P5 — Grounding capstone *(core shipped `v0.3.4`; rest deferred)*

**Shipped (core):** `engine._validate_evidence` flags each `Threat.evidence` item `verified`
iff its locator resolves against the post-redaction source the model saw (tolerant substring
+ a min-length floor so trivial fragments don't count); counts `ungrounded_evidence`;
**demote-not-drop** by default (`penthound_lymer_drop_ungrounded_evidence` OFF) — a
truncated-file anchor is *unverifiable*, not *fabricated*. Runs in the single
`_normalize_labeled` seam (gate-safe: never in the replay path). No-op until a producer emits
evidence, so flag-off is byte-identical.

**Deferred:** the emit-evidence prompt change (the producer — a live-measured step);
kind-aware anchor resolution (file:line vs quoted snippet); opt-in self-consistency
(`sample_n>1`, merge by exact `stable_id`); finalize `stage_stats` telemetry; wire
`evidence`/`data_classification` into `export.py` (SARIF/CSV) and the UI (needs `web-build`).

## Dependency graph & critical path

```
P0 ──┬─→ P1 ─┐
     ├─→ P2 ─┴─→ P3 ─┬─→ P4b ─→ P5
     ├─→ P4a ────────┘
     └─→ [retired-pending-review]   (standalone bugfix, no deps — shipped)
```

**Critical path:** `P0 → P1 → P2 → P3 → {P4b, P5}`. P4a hangs off P0 (disjoint from engine
work). Cheapest visible-trust wins to pull forward: the P2 N/A counter and P4a store
hydration.

## Decisions that need a human

1. **Should staged ever become the default**, or stay an opt-in "thorough" mode? (Staged
   is slower; what recall/coverage delta justifies the flip?)
2. **`data_classification` source** — model-inferred, UI-provided, or both? And with the
   consequence-class dimension, is a +1 impact-band ceiling right, or +2 for
   restricted-data × integrity-consequence × boundary-crossing?
3. **Is P4b a separate cross-team task?** (touches the external Penthound agent contract).
4. **Global `enumerate_parallelism`** default — right budget for the provider rate limit
   under one uvicorn worker?

## Explicitly rejected (anti-gold-plating)

Map-reduce / agentic-tool-use ingestion, a durable/distributed job queue, per-stage model
selection, multi-model comparison, and — from the cross-pollination review — curated-registry
/ structured-YAML lint and catalog-ID-only enumeration + an audit process (depend
on inputs and consumers Lymer doesn't have; the *principle* survives in P5 evidence
+ the P1 strike log, the *machinery* doesn't transfer).
