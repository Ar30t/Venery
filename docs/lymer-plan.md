# Lymer — maturity roadmap

How the STRIDE threat-modeling engine (`lymer/`) evolved from a single-pass
LLM generator into a deterministic, measured, lifecycle-aware tool — and what's
still planned. Origin: an expert multi-lens maturity assessment that produced a
ROI-ordered, 5-phase plan. Each phase was built, adversarially reviewed, and
verified against the eval gate before landing.

## Shipped (branch `v0.2.4`)

| Phase | Theme | What landed |
|---|---|---|
| **1** | Deterministic core + eval flywheel | Severity is **computed** from a likelihood×impact matrix (`engine.risk_from_matrix`), not taken from the LLM (the model's value is kept as advisory `llm_severity`); every threat gets a reword-stable `stable_id`; the eval (`evaluation.py`) gained precision/anti-padding, per-STRIDE recall, severity-consistency, and a **deterministic replay gate** (`replay_evalset` + `compare_to_baseline`) run with `make eval*`. |
| **2** | Grounding & coverage | Closed `Component.kind` (DfdKind) with coercion; server-computed `DataFlow.crosses_boundary`; a **STRIDE-per-element coverage matrix** with visible gaps; `model_quality` counters; assumptions / out-of-scope. All name matching normalized so drift can't fake gaps. |
| **3** | Taxonomy & ingestion | Validated **CWE / CAPEC / ATT&CK / OWASP** tags (bundled offline allowlists, `taxonomy.py`) shown as chips; repo ingestion fixed (segment-based skip, IaC/CI first-class with a reserved quota). |
| **4** | The living register | **Non-destructive persistence** (findings matched by `stable_id` carry status across re-models; re-rated survivors flagged `needs_review`); versioned `threat_models` snapshots; **re-model diff** (`diff.py`) + "Changes since last model" UI. |
| **5** | Kill-chains | **Attack paths** (`AttackPath`): the model chains threats by title, the engine resolves to stable_ids and drops dangling/short paths; rendered as a chained UI. |
| — | Interop | **SARIF + CSV export** (`export.py`): SARIF 2.1.0 (GitHub code scanning) + CSV with formula-injection guarding, via `GET /api/threatmodel/asset/{id}/export`. |

## Deferred backlog (planned, not yet built)

Ordered roughly by value. Items are separable; some need a live-LLM eval pass to tune.

### Close the Penthound loop by `stable_id`  *(highest leverage; a dedicated effort)*

Make Lymer's **predictions** get **validated** by Penthound's active pentest, closing
the design-time → runtime feedback cycle:

```
Lymer predicts a threat (status "predicted")
  → "Validate in Penthound" seeds an active scan of the target
  → Penthound exploits it (or not)
  → the predicted threat flips: confirmed | refuted | (stays predicted)
```

The lifecycle status enum (`predicted → open → confirmed → refuted → mitigated → fixed`,
`venery/models.py`) and `store.set_finding_status` already exist; the **linking** is the
gap. Today `venery/correlate.py` **is wired** — it's called by
`POST /api/scans/{id}/sync-findings` (`penthound/web/api/scans.py`) — but its deterministic
tier is effectively dormant: `stable_id` flows only through metadata (it's never hydrated
onto `Finding.stable_id`, and Penthound findings don't carry it), so correlation falls back to
the `CWE|endpoint` join and then loose keyword matching (which over-claims). The plan:
thread each threat's `stable_id` from the Lymer hand-off → into the Penthound scan it
seeds → onto the resulting confirmed finding, then correlate **by id** (exact, no
over-claiming) and drive `set_finding_status`.

Why it's a scoped effort, not a quick `correlate` tweak:
- `correlate` is wired, but its deterministic `stable_id` tier never fires — no `stable_id`
  reaches `Finding.stable_id`, so today it degrades to `CWE|endpoint` + keyword matching.
- The Lymer→Penthound seed (`Lymer.tsx` `validateInPenthound` → `/scan/new`) passes
  only free-text instructions — no `stable_id`s flow through.
- Penthound findings come from a sandboxed LLM agent, so faithfully carrying an id back onto
  the right finding has a reliability caveat (id-match should be best-effort, keyword a
  fallback; never auto-confirm without evidence).
- Penthound → Reports is a manual sync — another hop the correlation rides on.

### Other deferred items

- **Structured, framework-mapped mitigations** — promote `mitigations: list[str]` to
  `list[Mitigation]{description, control_refs[], verification, priority, effort}`; coerce
  loose framework names; score mitigation coverage in the eval (advisory).
- **Data-classification-anchored impact** — `Component.data_classification` (closed enum) +
  data assets; derive `impact` from the worst-classified data a threat reaches and feed the
  risk matrix. *Eval-sensitive (changes severity computation) — measure before locking in.*
- **Config-gated 2nd-pass completeness review** — an optional cheap second LLM call that
  re-examines coverage-matrix `gap`/`not_applicable` cells and merges additive threats;
  raise enumeration `reasoning_effort` low→medium. *Latency/cost — gate behind config and
  measure the recall delta via the eval first.*
- **Map-reduce ingestion for large repos** — shard extract → synthesize → STRIDE over the
  merged model when the tree is truncated; surface files-seen/total honestly.
- **Threat-model-as-code round-trip** — a committable `threatmodel.yaml` + an import mode
  that seeds/refines (imported human decisions always win; LLM only adds new threats).
- **Source-span citations** — optional `Threat.evidence[{source, locator}]`; validate cited
  anchors exist in the supplied source and drop fabricated ones.
- **Eval-corpus expansion** — add `source_kind=code`/`prd` and adversarial cases
  (empty/garbage, benign, prompt-injection) to `evals/cases.json`; re-baseline via
  `make eval-capture`.

## Explicitly out of scope (anti-gold-plating)

CVSS/DREAD for design risk, OSCAL/STIX/Threat-Dragon round-trip exporters, dual-tracker
DefectDojo sync, NIST/ASVS compliance roll-ups, LLM-as-judge as the *default* eval matcher,
and a durable/distributed job queue — each adds ceremony without raising real
threat-coverage or trust for an interactive tool.
