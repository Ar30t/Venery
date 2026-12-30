# Modules

Besides Penthound ([penthound.md](penthound.md)), Venery Security ships Lymer: a FastAPI
router that talks to the LLM and writes a fresh snapshot of findings into the shared
store.

| Module | Router prefix | External system | Persists to store? |
|--------|---------------|-----------------|--------------------|
| Lymer | `/api/threatmodel` | LLM (+ GitHub/Confluence) | Yes — `source=lymer`, `status=predicted` |

Integration auth and endpoints used are documented in
[integrations.md](integrations.md); the full route list is in [api.md](api.md).

---

## Lymer — STRIDE threat modeling

`lymer/` — turns a system description into a STRIDE threat model using the
platform LLM directly (`litellm.acompletion`, `num_retries=2`), independent of the
Penthound agent loop.

**Inputs** (`mode`):

- `text` — a free-form system description.
- `github_repo` — a repo URL; the connector builds a code digest (up to 40
  "interesting" files, char-budgeted to 8k/file and 80k total, first 300 paths)
  via the GitHub API. Truncated trees and per-file fetch errors are tolerated.
- `github_file` — a single file / PRD URL (must be a `.../blob/<ref>/<path>` URL);
  a `.pdf` path is fetched as bytes and run through the PDF extractor.
- `confluence` — a Confluence page (needs `PENTHOUND_CONFLUENCE_*`).
- PDF upload — a PRD PDF (≤ 15 MiB), text extracted with `pypdf` (no OCR — a
  scanned/image PDF yields no text and errors).

GitHub access can use `PENTHOUND_GIT_PAT` for private repos.

**Source text is redacted before it leaves for the provider** — a conservative,
pattern-based scrubber masks PEM keys, URI passwords, `Bearer` tokens, secret-keyed
`key=value`/`"key":"value"` pairs, and standalone JWT/AWS/GitHub/Slack/Google/Stripe
tokens. On by default; disable with `PENTHOUND_LYMER_REDACT` (`0`/`false`/`no`/`off`).

**Output** — a `ThreatModelResult`: components (each with a trust `zone`), trust
boundaries, data flows, and a threat register. Each `Threat` has a STRIDE category,
description, attack scenario, likelihood, impact, severity, mitigations, a
`penthound_testable` flag, and a rationale. The LLM output is tolerant-parsed (handles
code fences/prose) and enum-coerced (unknown severity/level → `medium`, unknown
STRIDE → `Tampering`); threats are sorted by severity. Reasoning models run with
`reasoning_effort="low"`; non-reasoning models with `temperature=0.2`.

**Async jobs** — alongside the synchronous `POST /api/threatmodel` (and
`/upload`), there is an in-memory async job queue: `POST /api/threatmodel/jobs`
(and `/jobs/upload`) return `202` with a `job_id`; `GET /api/threatmodel/jobs` and
`GET /api/threatmodel/jobs/{job_id}` poll status (`queued → running → done|error`,
with a `stage` field) and return the full result once `done`. Jobs are in-memory
only — lost on restart — capped at `PENTHOUND_LYMER_MAX_JOBS` (default 4)
concurrent and 500 retained. The *result* survives job eviction because the API
persists it durably to the store. Source/model errors surface on the job, not as
HTTP errors.

**Persistence** — upserts an asset (`kind=repo` for a GitHub repo, else `system`),
snapshot-replaces `source=lymer` findings, and bulk-adds one finding per
threat with `status=predicted` and `category=<STRIDE category>`. Persistence is
best-effort and never fails the request/job.

**In the UI** — describe/repo/PRD/upload tabs, a STRIDE register with a severity
filter, a trust-boundary diagram, and a "Validate in Penthound" action that seeds a
scan (plus a bulk CTA for critical/high `penthound_testable` threats).

> Severity is **computed** from likelihood × impact via a fixed risk matrix; the
> model's own guess is kept as advisory `llm_severity` only. MITRE ATT&CK (and
> CWE/CAPEC/OWASP) tagging **is** implemented, and the predicted→confirmed
> correlation loop **is** wired via keyword + `CWE|endpoint` correlation when a
> Penthound scan syncs findings — see [api.md](api.md). Attack trees are **not**
> implemented here.
