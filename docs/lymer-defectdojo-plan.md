# Lymer → DefectDojo integration plan

Status: DESIGN (researched + adversarially verified against DefectDojo source, 2026-07-22).
DefectDojo versions checked: master (3.1.200) and 2.x tags — semantics identical for everything
used here; version-specific notes flagged inline.

Companion: `docs/lymer-orchestration-plan.md` (threat-model pipeline),
`penthound/integrations/defectdojo/` (existing Penthound→Dojo integration we reuse).

---

## 1. DefectDojo mental model (what each object is for)

```
Product Type            e.g. "Threat Models" — policy bucket: SLA config, notifications
  └─ Product            one per ASSET (repo/system) — DEDUP SCOPE is the Product
       └─ Engagement    "Threat Model" (CI/CD type) — a container of test activity
            └─ Test     ONE long-lived "Lymer" test — REIMPORT SCOPE is the Test
                 └─ Finding   one per threat — carries all lifecycle flags
```

Finding lifecycle flags: `active`, `verified`, `duplicate`, `false_p`, `risk_accepted`,
`out_of_scope`, `is_mitigated`/`mitigated`. Severity: Critical/High/Medium/Low/Info —
maps 1:1 to Lymer's computed severity (existing map in
`penthound/integrations/defectdojo/mapper.py:10-25`).

Two write APIs:
- `POST /api/v2/import-scan/` — creates a NEW Test each call. Use exactly once per asset
  (with `auto_create_context=true` it creates product type/product/engagement/test on the fly).
- `POST /api/v2/reimport-scan/` — updates an EXISTING Test **declaratively**: you send the
  full current register; Dojo computes created/untouched/closed/reactivated. This is the
  lifecycle engine for a living threat register.

Reimport semantics (source: `dojo/importers/default_reimporter.py`):
- matched + active → **untouched** (fields are NOT rewritten — analyst edits survive)
- matched + previously mitigated → **reactivated** (unless `do_not_reactivate`)
- matched + false_p / risk_accepted / out_of_scope → **untouched, verdict preserved**
  (`process_matched_special_status_finding`), incoming record discarded
- incoming with no match → **created**
- existing in the Test but absent from the file → **closed as mitigated** when
  `close_old_findings=true` (default true on reimport), scoped to the same `service` value
- response `statistics.delta` = created/closed/reactivated/untouched counts
  (requires `DD_TRACK_IMPORT_HISTORY`, default on)

## 2. How deduplication decides "same finding" (the crux)

Two separate mechanisms, same keys:
- **Reimport matching** — scoped to ONE Test. Primary lifecycle driver.
- **Deduplication** — scoped to the whole PRODUCT (across engagements/tests/scan types),
  runs after import on new findings. Safety net. Gated on System Settings
  `enable_deduplication` (DEFAULT OFF — must enable).

Algorithm is chosen **per scan type / test type** via
`DEDUPLICATION_ALGORITHM_PER_PARSER` (env: `DD_DEDUPLICATION_ALGORITHM_PER_PARSER`):

| Algorithm | Matches when | Trap |
|---|---|---|
| `legacy` (default for unlisted types) | title-or-CWE candidates + endpoint/file+line + legacy hash | fragile, avoid |
| `hash_code` | equal `hash_code` (+ endpoint host/path gate) | hash fields default to `title+cwe+line+file_path+description(+service)` for Generic/SARIF |
| `unique_id_from_tool` | equal UID, **same test type only**; endpoints ignored | none if UID is well-designed |
| `unique_id_from_tool_or_hash_code` | **true OR** — either key matches (+ endpoint gate) | distinct UIDs do NOT prevent a hash-branch merge |

What happens to a duplicate: the NEWCOMER gets `duplicate=true, active=false`, linked to the
older original. **Nothing is deleted** (unless System Settings `delete_duplicates` is on —
keep it off). Reversible: `POST /api/v2/findings/{id}/duplicate/reset`.

**Answer to "same issue, different context — merged or not?"** Under Dojo DEFAULTS for
Generic Findings Import (`hash_code` over title+cwe+line+file_path+description), two threats
differing only in component/severity/endpoint-query **would merge** (newcomer flagged
duplicate + inactive). Under the config below it is impossible by construction, because
identity = `stable_id`, which already encodes `component|stride|normalized_title`.

## 3. Identity scheme

```
unique_id_from_tool = f"lymer:v1:{asset_key}:{threat.stable_id}"
vuln_id_from_tool   = threat.stable_id                      # bare, human-searchable
service             = asset_key                             # constant per asset
asset_key           = sha256(f"{asset.kind}|{asset.identifier}")[:12]
```

- `asset_key` is hashed (not the raw identifier): unambiguous to parse, case-preserving,
  survives a venery SQLite rebuild (row ids don't).
- `v1:` versions the **derivation scheme**. If `stable_id` derivation
  (`lymer/engine.py:275-289` — `sha256(component|stride|normalized_title)[:16]`)
  ever changes, bump to `v2:` and ship an explicit migration instead of silent churn.
- Engine already guarantees one threat per stable_id per model (highest severity wins,
  `engine.py:591-615`) → no UID collisions within a report.

## 4. Scan type + Dojo deployment config

**Generic Findings Import JSON with top-level `"type": "Lymer"`.** This auto-creates
test type **`Lymer Scan (Generic Findings Import)`**, and because Dojo resolves dedup
config by `test_type.name` BEFORE `scan_type`, we get a private per-integration dedup
namespace with zero Dojo forking — exactly how Dojo wires its own native threat-model
parsers (ThreatComposer, Threagile: both `unique_id_from_tool_or_hash_code` on a
tool-supplied threat id; IriusRisk: `hash_code` over `[title, component_name]`).

Rejected: **SARIF** (our `to_sarif` emits no fingerprints — stable_id sits in the
non-standard `properties.stableId` bag Dojo ignores; severity collapses to 3 levels;
impact/mitigation/tags map awkwardly). **Custom parser** (requires code inside the Dojo
image for zero gain — every field we need is in the Generic JSON whitelist).

On the DefectDojo deployment (env vars, merged into settings at startup):

```bash
DD_DEDUPLICATION_ALGORITHM_PER_PARSER='{"Lymer Scan (Generic Findings Import)": "unique_id_from_tool"}'
DD_HASHCODE_FIELDS_PER_SCANNER='{"Lymer Scan (Generic Findings Import)": ["unique_id_from_tool"]}'
```

- **Pure `unique_id_from_tool`, NOT the OR variant** — the OR's hash branch can merge
  distinct-UID findings with colliding hashes.
- The hashcode override makes our stored `hash_code = sha256(uid + service)` — structurally
  incapable of colliding with any scanner's title/CWE-based hash, so when a ZAP/Trivy
  finding runs ITS product-wide dedup, our findings can never match it (cross-tool
  absorption impossible in both directions).
- System Settings: `enable_deduplication` **ON** (default is off!), `delete_duplicates` OFF,
  `false_positive_history` OFF (mutually exclusive with dedup anyway).
- Not retroactive: if findings existed before the env vars, run
  `manage.py dedupe --parser "Lymer Scan (Generic Findings Import)" --hash_code_only`.
- **Degraded mode** (env vars not deployed → falls back to `hash_code` legacy fields):
  we embed `Threat {uid} on component {component}` as the FIRST LINE of every description —
  uid+component are then inside the hashed text, so distinct threats still never merge;
  the only loss is edit-resilience (text changes fork close+create pairs).
- Leave `deduplication_on_engagement` at default false (uid-only hashes already firewall
  us; the flag would break the accidental-double-import dedup safety net).

## 5. Topology & field mapping

| Venery | Dojo | Value |
|---|---|---|
| — | Product Type | `Threat Models` — attach an **advisory SLA config** (long/no deadlines) + muted notifications |
| venery asset | Product | per-asset (default) or pinned `product_id` (safe: identity is UID-scoped) |
| modeling activity | Engagement | `Threat Model`, CI/CD type |
| living register | Test | ONE per asset, `test_title="Lymer"`, reimported forever; `version=v{n}`, `commit_hash`/`branch_tag` for repo assets |

Per-finding JSON: `title` verbatim; `severity` via existing mapper; `description` =
uid/component first line + description + boundary/zone context + evidence locators;
`steps_to_reproduce` = attack_scenario; `mitigation` = mitigations bullet list;
`impact` = impact text; `severity_justification` = likelihood×impact matrix + llm advisory
+ rationale; `cwe` = first numeric CWE; `references` = CWE/CAPEC/ATT&CK/OWASP links +
deep link to the Venery UI; `component_name` = component (display only — NOT identity);
`tags` = `["lymer", "stride:<cat>", "penthound-testable"?]` (no version tags — churn);
`date` = run date. **Never send** `active`/`verified` force flags, `push_to_jira`,
endpoints, file_path/line.

## 6. Push flow

First push per asset (no cached link): `import-scan` with `auto_create_context=true`,
`close_old_findings=false`, params per §5. Cache `product_id/engagement_id/test_id` +
`last_pushed_version` + `last_pushed_severities` (JSON) in a new venery table
`dojo_links(asset_id PK, ...)` (needs a small store migration — the store has no migration
framework; use `CREATE TABLE IF NOT EXISTS` like existing tables).

Every later version: `reimport-scan` with `test={id}` (fallback lookup:
product+engagement+test_title; rebuild link on 404), `service={asset_key}` (MUST never
vary — reimport closure is service-scoped), `close_old_findings=true`,
`do_not_reactivate=false`, `minimum_severity=Info`.

**Post-reimport reconciler** (reimport never rewrites matched findings): for each severity
change, `PATCH /api/v2/findings/{id}` ONLY if current Dojo severity ==
`last_pushed_severities[stable_id]` (analyst untouched); else note + `severity-drift` tag.
Reconcile against the FULL register vs `last_pushed_severities` (not just the version diff)
so a failed reconciler run self-heals next push. Text sync: off by default
(`lymer_defectdojo_sync_text`); canonical prose lives in Venery.

**Penthound verified flip**: in `penthound/web/api/scans.py` sync-findings, right after
`correlate()` flips predicted→confirmed (scans.py:104-109): look up by
`unique_id_from_tool`, `PATCH {"verified": true}` + note "Validated by Penthound scan …"
(+ tag `validated:penthound`). **No `active` flip** — never resurrect FP/risk-accepted/closed
findings; if the Dojo finding is already closed (threat absent from latest model), set
verified + note and surface for analyst review, don't reopen.

**Hook point**: single seam inside `_persist` (lymer/api.py:155-160) right after
`_persist_sync` — covers all four entry points (create/upload/both job runners). Contract
identical to persistence: best-effort, never fail the job, `asyncio.to_thread` for the
blocking client (never `asyncio.run()` in the running loop), errors recorded à la
`record_defectdojo_error` and surfaced in the UI. Plus a manual
`POST /api/threatmodel/asset/{asset_id}/push-defectdojo` for backfill/retry.

Config (house pattern, `penthound/config/config.py` next to the penthound_defectdojo block;
reuse `penthound_defectdojo_url`/`_api_key` — one Dojo instance):
`lymer_defectdojo_enabled` (default off), `_product_mode` (per_asset|fixed),
`_product_id`, `_product_type` ("Threat Models"), `_engagement_name`, `_test_title`,
`_minimum_severity` (Info), `_sync_severity` (on), `_sync_text` (off),
`_verified_on_confirm` (on). Settings UI: extend `web/src/penthound/Integrations.tsx`
(remember `make web-build`).

## 7. Use-case matrix (all under the recommended config)

| # | Scenario | Dojo behavior | Integration action |
|---|---|---|---|
| 1 | First push of model v1 | import-scan creates everything; all findings created, active+unverified | cache ids in dojo_links |
| 2 | Identical re-push / retry | reimport: all untouched, delta zeros | skip if `last_pushed_version >= n`; retries converge |
| 3 | v2 adds threats | new UIDs → created; log `delta.created == diff.added` as drift check | none |
| 4 | Threat absent in v2 | closed as mitigated (history/notes kept) | POST note "absent from model vN — may be model variance, not remediation" (only TRIAGED absentees get venery retired-pending-review; untriaged just drop) |
| 5 | Closed threat returns in v3 | reactivated (same finding, full history) | none |
| 6 | Severity re-rate, same stable_id | reimport leaves it untouched → stale | reconciler PATCH iff analyst untouched; else note+tag |
| 7 | Text reword, same stable_id | untouched; drift accepted | optional sync_text |
| 8 | **Same title, DIFFERENT component** | **kept separate — different stable_id → different UID; no hash branch exists; even degraded-mode hashes differ (uid in description)** | none — core guarantee; smoke-test at deploy |
| 9 | Same weakness also found by ZAP/Trivy in same product | never merges either direction (UID never cross-tool; our hash structurally alien) | correlation happens in Venery; expressed as Penthound verified flip + cross-notes |
| 10 | Two assets, identical threat | separate (different Products; UID namespaced by asset_key; service partitions closure) | none |
| 11 | Analyst marks FP, model re-pushes it | FP preserved forever (special-status untouched, incoming discarded) | optional back-sync FP → venery `refuted` |
| 12 | Analyst risk-accepts | preserved across reimports; stays inactive | optional back-sync annotation |
| 13 | Risk acceptance expires | Dojo reactivates natively; next reimport treats as ordinary active | reconciler must treat as analyst-owned (note-only) |
| 14 | Penthound confirms threat | nothing today | PATCH verified=true + note; no active flip; closed-finding case = verified+note+review flag |
| 15 | Asset decommissioned | nothing automatic — findings stay active forever | explicit action: empty reimport w/ close_old → close engagement → tag product; never DELETE |
| 16 | SLA/paging | default SLA would page on Critical predictions | advisory SLA config on the Threat Models product type; verified=false until confirmed |
| 17 | JIRA | close/reactivate churn would flap tickets | never `push_to_jira`; escalate deliberately (or rule: only verified=true) |
| 18 | Component rename / title reword | identity churn: close+create, triage orphaned on closed finding | detect (large closed∩created), warn, optional triage-migration; scheme-version prefix for engine changes |
| 19 | stable_id collision | engine dedupes upstream; one finding per UID reaches Dojo | assert UID uniqueness in the pusher |
| 20 | Push fails mid-flight | single multipart request; reimport is declarative → blind retry safe | never fail the job; don't advance last_pushed_version until 2xx; latest-version push heals all |
| 21 | Analyst edits fields in Dojo | all edits survive reimport | only the reconciler could clobber — hence its guard |
| 22 | Accidental second import-scan | dedup safety net marks newcomers duplicate (caveat: previously-mitigated originals are skipped by the regression guard → some stay active in the junk Test) | prevent: find-Test-before-import; recover: delete junk Test, relink |

## 8. Guardrails & edge cases (from adversarial review)

1. **Mass-closure guard**: a degraded LLM run emitting a near-empty register +
   `close_old_findings=true` would close the whole Dojo register. If
   `len(closing) / register_size > threshold` (e.g. 0.5), skip the push and surface a
   warning requiring the manual endpoint to force.
2. **First-push race**: job manager runs up to 4 concurrent jobs — two first pushes for one
   asset could both import-scan. Per-asset lock + find-Test-before-import.
3. **Out-of-order pushes**: manual endpoint must enforce `version >= last_pushed_version`
   (reimporting an old version would close newer threats).
4. **minimum_severity knob**: raising it later omits lower-sev findings from the next
   reimport → close_old mass-closes them. Warn on change, or filter client-side instead.
5. **Token RBAC**: `auto_create_context` needs product-type/product creation rights;
   reconciler needs finding-write. Document minimum role; `validate_connection` should
   probe and report missing permissions.
6. **Fixed/shared-product mode**: put asset_key in `test_title`
   (`Lymer {asset_key}`) so the name-based Test recovery stays unambiguous.
7. **Asset renamed/moved** (new kind|identifier): new Product + all-new UIDs; old Product
   lingers. Runbook: decommission old asset (UC15), then push new.
8. **Version compat**: `deduplication_execution_mode` param is 3.x-only — send only when
   the probed Dojo version supports it. `statistics.delta` checks need
   `DD_TRACK_IMPORT_HISTORY` (default on) — degrade gracefully.
9. **Reconciler guard false-negative** (accepted): an analyst who manually reset severity
   to exactly the model's value is indistinguishable from "never touched".
10. **Intentional-merge escape hatch** (documented, not default): a team that WANTS
    same-weakness contexts to merge can switch the test type to `hash_code` with coarse
    fields (title+cwe) — supported by config, explicitly not recommended.

## 9. Verify during implementation (two claims not settled by primary sources)

- `GET /api/v2/findings/?unique_id_from_tool=...` as an API filter param (the reconciler
  and verified-flip depend on it; fallback: filter by `test={id}` + `vuln_id_from_tool`,
  or list-and-match client-side).
- Reimport matching being fully independent of System Settings `enable_deduplication`
  (degraded-mode reasoning leans on it; verify once against a live instance).

## 10. Deployment checklist

1. Dojo: set the two `DD_*` env vars; enable System Settings deduplication; create
   "Threat Models" product type + advisory SLA config; mint a token with the documented role.
2. Venery: config keys + Integrations UI section; `validate_connection`.
3. First push; confirm Test Type = `Lymer Scan (Generic Findings Import)` and the
   Test page shows algorithm `unique_id_from_tool`.
4. Smoke tests: (a) two same-title threats on different components → two findings, neither
   duplicate; (b) re-push unchanged → delta all-untouched; (c) drop one threat → exactly
   one closed.
