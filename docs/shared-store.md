# Shared store, posture & correlation

All durable findings from every module live in one SQLite database with a tiny
data model: **Assets** (things you care about) and **Findings** (issues against
them). A single **posture score** summarizes them, and **correlation** links
predicted threats to confirmed vulnerabilities.

Code: `venery/models.py`, `venery/store.py`, `venery/posture.py`,
`venery/correlate.py`, `venery/api.py`.

## Data model (`venery/models.py`)

### Asset

| Field | Type | Notes |
|-------|------|-------|
| `id` | str | UUID hex. |
| `kind` | `AssetKind` | Default `system`. |
| `identifier` | str | Stable natural key; unique together with `kind`. |
| `name` | str | Display name. |
| `metadata` | dict | Arbitrary JSON. |
| `created_at` / `updated_at` | str | UTC ISO timestamps. |

**`AssetKind`**: `repo`, `url`, `cluster`, `namespace`, `workload`, `system`,
`device`, `account`, `saas_app`, `cloud_resource`, `other`.

### Finding

| Field | Type | Notes |
|-------|------|-------|
| `id` | str | UUID hex. |
| `asset_id` | str \| None | FK to `assets` (cascade delete). |
| `source` | `Source` | Which module produced it. |
| `category` | str | STRIDE category / vuln class / policy name / gap kind. |
| `title` | str | — |
| `severity` | `Severity` | Default `medium`. |
| `status` | `Status` | Default `open`. |
| `description` | str | — |
| `stable_id` | str \| None | Cross-system correlation key on the Pydantic model. Not a DB column — persisted into `metadata`. |
| `metadata` | dict | Module-specific extra data. |
| `created_at` / `updated_at` | str | UTC ISO. |

**`Source`**: `lymer`, `penthound`, `manual`, plus values no current code writes:
`dlp`, `aigateway`, `cspm`, and `hardlimits` / `identitystripper` / `caught4k` /
`domainguard`, kept so findings stored by those since-removed modules still load.

**`Severity`**: `critical`, `high`, `medium`, `low`, `info`.

**`Status`**: `predicted`, `open`, `confirmed`, `refuted`, `mitigated`, `fixed`.

### Status lifecycle

```
predicted (Lymer) ──▶ open ──▶ confirmed / refuted (Penthound) ──▶ mitigated / fixed
```

- `predicted` — a threat model prediction (Lymer).
- `open` — a live issue (manual).
- `confirmed` / `refuted` — validated by Penthound (or correlation).
- `mitigated` / `fixed` — resolved; excluded from the posture score.

> The write API (`POST /api/findings`, `PATCH /api/findings/{id}`) accepts
> `severity`/`status`/`source` as free-form strings rather than enforcing the
> enums above. Out-of-vocabulary values are accepted and fall back to default
> weights in the posture calculation. See [Roadmap](roadmap.md).

## The store (`venery/store.py`)

A thin layer over SQLite. A connection is opened **per operation**
(`check_same_thread=False`, `PRAGMA foreign_keys=ON`), which keeps it safe to call
from FastAPI's threadpool. The schema is created on first use.

- **Location**: an explicit `db_path` passed to `Store(...)` wins; else
  `VENERY_DB_PATH` if set; else `~/.penthound/venery.db`. The parent directory is
  auto-created on first connect.
- **Schema**: `assets(... UNIQUE(kind, identifier))` and `findings(...
  FOREIGN KEY(asset_id) → assets ON DELETE CASCADE)`, with indexes on
  `findings(asset_id)` and `findings(source)`.
- A module-level singleton `store` is imported across the app.

### API

| Method | Purpose |
|--------|---------|
| `upsert_asset(kind, identifier, name, metadata)` | Insert by `(kind, identifier)` or update name/metadata/`updated_at` (id/created_at preserved). |
| `get_asset(id)` / `list_assets()` / `delete_asset(id)` | Asset CRUD. `list_assets` orders by `updated_at DESC`; delete cascades to findings and returns `bool`. |
| `add_finding(title, *, source, asset_id, category, severity, status, description, metadata)` | Create a single finding (`title` positional, rest keyword-only). |
| `add_findings(findings: list[dict])` | Bulk insert in **one transaction** (`executemany`); returns the count. Backs snapshot-replace re-syncs. |
| `list_findings(*, asset_id, source, status, severity)` | Filtered list (fixed column allow-list, bound params), `created_at DESC`. |
| `get_finding(id)` / `set_finding_status(id, status)` | Read / status update (recorded in the history). Setting status on a missing id is a no-op and returns `None`. |
| `record_scan(...)` | Merge a Penthound scan into an asset's findings; see below. |
| `list_finding_events(id)` | A finding's history, oldest first. |
| `delete_findings(*, asset_id, source)` | **Snapshot-replace primitive** — clear one module's findings for one asset; returns rowcount. |
| `clear_all()` | Wipe all findings, threat models, then all assets in one commit; returns `{"findings": n, "threat_models": n, "assets": n}`. Backs the UI "Clear reports". |

### Penthound sync: findings are merged, not replaced

`POST /api/scans/{id}/sync-findings` calls `store.record_scan(...)`, which merges one
scan into the asset's findings in a single transaction. It never deletes a finding.

| The scan… | Result |
|-----------|--------|
| reports a new finding | Added as `confirmed`. |
| reports one already stored | Same row and id; wording and severity follow the newest scan. |
| reports one marked `fixed` | Reopened as `confirmed`, but only if the scan started after it was marked fixed. |
| reports one marked `refuted` or `mitigated` | Status kept. |
| completes without reporting it | Status kept; "not seen" is recorded. Stopped and diff-only scans record nothing. |
| is a rerun that validated it as `fixed` | Marked `fixed`, unless its status was changed after the rerun started. |

A finding is recognised by exact title plus CWE, location and method. If only the title
changed, it still matches when exactly one stored finding is at that place
(`venery/matching.py`). A reworded finding with no CWE or location is stored as new.

Each scan sighting and status change is kept in the `finding_events` table and shown
under **History** in the Reports drawer (`GET /api/findings/{id}/history`).

### Snapshot-replace semantics

Lymer replaces its findings on each re-model, carrying statuses over by `stable_id`:

```
upsert_asset(...)                              # ensure the asset exists
store.delete_findings(asset_id, source="...")  # drop this module's prior findings
store.add_findings([...])                       # re-add the fresh set (or add_finding per item)
```

So Lymer's view of an asset is fully refreshed each run. (The trade-off: a sync that
runs during a partial upstream outage can replace a full snapshot with a smaller one.)

There are **no schema migrations / versioning** — tables are created with
`CREATE TABLE IF NOT EXISTS`. Plan column changes accordingly.

## Posture score (`venery/posture.py`)

One integer 0–100 (higher is better) plus a letter grade, computed over all
**active** findings (status not in `{fixed, mitigated, refuted}`).

```
penalty = Σ  SEVERITY_WEIGHT[severity] × STATUS_MULTIPLIER[status]
score   = 100                      if no active findings
        = round(100 × e^(−penalty / 50))   otherwise
```

| Severity | Weight |   | Status | Multiplier |
|----------|--------|---|--------|------------|
| critical | 25 |   | confirmed | 1.0 |
| high | 10 |   | open | 0.7 |
| medium | 3 |   | predicted | 0.4 |
| low | 1 |   | *(other)* | 0.7 |
| info | 0 |   | | |

*(Unknown severities fall back to weight 1.0.)*

**Grades**: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, else F.

The score degrades smoothly via exponential decay and never goes negative. A
confirmed critical hurts far more than a predicted low; resolving a finding
(marking it `fixed`/`mitigated`) removes its penalty entirely. `GET /api/posture`
returns `{score, grade, active_findings, by_severity}`.

## Correlation (`venery/correlate.py`)

Closes the loop between **predicted** (Lymer) and **confirmed** (Penthound)
findings. `correlate(predicted, confirmed)` extracts a shared
vulnerability-keyword vocabulary (`injection`, `sql`, `xss`, `ssrf`, `idor`,
`auth`, `rce`, `traversal`, `jwt`, `token`, … 33 keywords in `VULN_KEYWORDS`) from
each confirmed finding's title/category/**description**, and returns the ids of
predicted findings whose title/category (description excluded on the predicted
side) share a keyword. Matching is case-insensitive substring containment, so a
keyword like `auth` also matches text containing `authentication`/`authorization`.
If no confirmed keywords are found it returns `[]`.

This runs when Penthound findings are synced (`POST /api/scans/{id}/sync-findings`):
Lymer predictions that match a confirmed finding from that scan are flipped to
`confirmed`. The matching is a
deliberately simple keyword/substring intersection — it can over-match on common
tokens, so statuses remain editable in Reports.

## Platform API

The venery `platform` router exposes the store and posture over `/api/...` —
asset and finding CRUD, `GET /api/findings/summary`, and `GET /api/posture`. Full
details in [api.md](api.md#venery-platform--api).
