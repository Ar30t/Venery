---
name: retest-prior-findings
description: Rerun validation workflow for confirming, fixing, or superseding prior scan findings
---

# Rerun Prior Findings Validation

This scan is a **rerun** linked to a parent run. Prior findings are read-only context; you must validate each one before `finish_scan`.

## Required workflow

1. **Validate every prior finding** — call `validate_prior_finding` once per prior ID with evidence-backed notes.
2. **Deep-dive per user instructions** — re-test endpoints, code paths, or chains named in special instructions.
3. **Hunt for new issues** — look for regressions, partial fixes, and vulnerabilities not in the prior list.
4. **Report new findings** — use `create_vulnerability_report` only for materially new issues.
5. **Finish** — call `finish_scan` only after all prior IDs are validated and subagents are idle.

## validate_prior_finding

| Status | When to use |
|--------|-------------|
| `confirmed` | Issue still reproducible with same root cause |
| `fixed` | Issue no longer reproducible; fix appears effective |
| `not_reproducible` | Could not reproduce (environment, access, or changed preconditions) |
| `partial` | Mitigated but incomplete (e.g., rate limit added but bypass remains) |

Do not call `create_vulnerability_report` to re-validate an existing prior ID — use `validate_prior_finding` instead.

## create_vulnerability_report vs validation

- **Same issue as a prior finding** → `validate_prior_finding` with appropriate status.
- **Materially different issue** (new endpoint, different root cause, new impact) → new report via `create_vulnerability_report`.
- Dedupe applies to new reports in this run only; prior snapshot IDs are separate.

## Delegation

For large prior lists or user instructions naming specific findings:

- Spawn focused subagents per critical prior finding (inherit context).
- Each subagent should validate its assigned prior ID(s) and return evidence.
- Root agent validates any remaining IDs and synthesizes in `finish_scan`.

## finish_scan

`finish_scan` is blocked until every prior finding ID has a validation record. Include validation outcomes in the executive summary and methodology sections.

## Inherited memory

When the parent run had notes or wiki pages, they are copied into this run at startup:

- **Notes** — `notes/notes.jsonl` (use `list_notes` / `get_note` for methodology, plan, findings context).
- **Wiki** — `wiki/*.md` mirrors (especially useful for whitebox repo maps).
- **Prior reports** — `prior_findings/vuln-NNNN.md` contains the full original PoC and analysis.

Treat inherited content as reference from the parent pass. Update with new discoveries via note tools; do not treat copied prior reports as new findings.

Before validating each prior ID, read `prior_findings/<id>.md` when available so your validation notes reference the original evidence.

Do not re-report prior IDs via `create_vulnerability_report` — use `validate_prior_finding` instead.
