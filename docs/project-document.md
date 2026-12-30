# Venery Security — Project Document

**A short PRD-style write-up: problem, scope, out-of-scope, and the approach.**

| | |
|---|---|
| **Product** | Venery Security |
| **Tagline** | No fluff. No fear. Just security that hits back. From code to cloud, we find what can screw you. |
| **Status** | Working end-to-end spine; **pre-production** (safety controls such as sandbox egress limits still open). |
| **Audience for this doc** | Anyone who wants the "what and why" in a few minutes — engineering, security leadership, new contributors. For the deep technical reference, see the [docs index](README.md). |

---

## 1. Problem statement

Most security teams do not have *one* security tool. They have *many*, and each one only
sees a slice of the picture:

- one tool to **threat-model** a new design,
- and another to **pentest** a running app.

Each tool has its own dashboard, its own idea of what "critical" means, and its own list
of findings. Nothing connects them. Because of that, three painful things happen:

1. **No single source of truth.** A vulnerability in the pentest tool and a related threat
   in the threat-modeling tool are never linked. The same risk can be "open" in one place
   and invisible in another.

2. **No shared score.** Every tool grades severity differently, so there is no honest way
   to add it all up. Leadership cannot answer a simple question: *"Are we more or less
   secure than last week, and why?"*

3. **Predicted risk and proven risk look the same.** A threat model says "this *could* be
   exploited." A pentest proves "this *was* exploited." Today those two facts live in
   different tools and are weighted the same — so teams either over-react to theory or
   under-react to a real, demonstrated hole.

The result is a fragmented stack that is expensive to run, hard to reason about, and slow
to act on. Security work gets done, but the organization can never see its true posture in
one place.

---

## 2. Scope

Venery Security is **one application** — a single web service with a single web UI — that
runs several security modules side by side and rolls everything they find into **one shared
store** and **one posture score**.

What is in scope for the product today:

### 2.1 The two working modules

| Module | What it does in plain terms |
|--------|------------------------------|
| **Penthound** | An autonomous AI penetration tester. LLM-driven agents run inside an isolated, throwaway Kali Linux sandbox (Docker or Kubernetes), look for vulnerabilities, write proof-of-concept exploit scripts, and **re-run those scripts to confirm the bug is real**. |
| **Lymer** | An AI threat modeler. Give it a description, a GitHub repo or file, a Confluence page, or a PRD PDF, and it produces a STRIDE threat model — the components, trust boundaries, data flows, and a list of likely threats. |

### 2.2 The shared core (the part that ties it together)

- **One findings store.** Every module that produces durable findings writes them as
  `Finding` records attached to `Asset` records, in one small SQLite database. So a single
  target accumulates its threat model and its pentest findings in one place.

- **One posture score.** All active findings are rolled into a single 0–100 number with a
  letter grade (A–F). Higher is better. A confirmed critical hurts the score far more than
  an unproven low-severity prediction; fixed and mitigated findings stop counting.

- **The predicted → confirmed loop.** When Lymer predicts a threat and Penthound later
  proves a matching vulnerability, the platform can **promote the prediction to
  "confirmed"** — so the score reflects *demonstrated* risk, not just theory.

- **Unified Reports.** Everything every module produces shows up in one Reports view, with
  consistent severity and status, and basic status management (open → confirmed →
  fixed, etc.) for free.

### 2.3 Delivery and operation (in scope)

- Ships as a **single Python service** (FastAPI) that also serves the **React web UI**.
- Runs locally with `make run-web` on port **8080**, or in **Kubernetes** with the bundled
  manifests.
- Talks to LLMs through **LiteLLM**, so it can use many model providers via one model id and
  API key.
- Integrations such as DefectDojo are optional: you only need credentials for the ones you
  actually use.

---

## 3. Out-of-scope items

These are explicitly **not** part of the product in its current form. They are listed so
expectations are clear; several appear on the roadmap as future work.

**Security and access control:**
- **Not locked down by default.** Sign-in (OIDC or API keys), role-based access and an
  audit log are built in, but the app runs open as a local admin until you configure one
  of them. Do that before anyone else can reach it.
- **No network-level scope enforcement.** Scan scope is set in the agent prompt; sandbox
  egress is unrestricted.

**Product capabilities not in this version:**
- **No PDF export; no attack trees.** SARIF and CSV export and MITRE ATT&CK/CWE/CAPEC/OWASP
  tagging are now implemented; reporting also includes the in-app Reports view, Markdown, and
  an optional DefectDojo export.
- **No automated remediation.** The product finds and verifies issues; it does not open
  pull requests or auto-fix them.
- **Threat modeling is single-shot STRIDE.** Severity is computed from likelihood × impact
  via a fixed 3×3 risk matrix (the model's guess is kept only as advisory `llm_severity`),
  and the predicted → confirmed correlation loop is wired via sync-findings — but that sync
  is still triggered manually, not fully automatic yet.

**Scale and operations not in this version:**
- **Single-node only.** Active scans and the live event stream are held in memory, the store
  is a single SQLite file, and run artifacts live on local disk. Running multiple replicas
  behind a load balancer is not supported without shared storage and sticky sessions.
- **Limited scan resume.** After a restart, a scan continues from its checkpoint only if its
  sandbox is still running; otherwise it is marked failed.
- **No enforced cost ceiling.** Token spend is tracked but not capped (only a flat iteration
  limit stops a runaway agent).
- **No CI ships with the repository.** Checks and evals run through local Make targets, and
  automated test coverage is currently measured on the Penthound package only.

---

## 4. Approach and solution

The guiding idea is simple: **measure security risk the way the business experiences it —
as one picture and one number — and only count a risk as "proven" when something actually
proved it.**

### 4.1 One service, many modules, one store

Instead of separate tools, Venery runs both modules inside **one FastAPI service**
that also serves the React single-page app. Each module is an independent router that does
its own job, but both agree on **one data model** — `Asset` and `Finding` — and write to
**one SQLite store**.

Every persisted finding carries three simple things:
- a **source** (which module found it),
- a **severity** (critical → info), and
- a **status** in a clear lifecycle: `predicted → open → confirmed / refuted →
  mitigated / fixed`.

To stay honest, each module uses **snapshot-replace**: on every sync it deletes its own
previous findings for a target and writes a fresh set, so the store never fills up with
stale entries.

### 4.2 One posture score everyone can read

All active findings (anything not yet fixed, mitigated, or refuted) are turned into a single
**0–100 score with an A–F grade**. The math is intentionally easy to explain:

- Each finding adds a **penalty**. Severity sets the base weight (critical = 25, high = 10,
  medium = 3, low = 1, info = 0) and status scales it (a **confirmed** risk counts fully at
  ×1.0, an **open** one at ×0.7, an unproven **predicted** one at ×0.4).
- All penalties are added up, then converted to a score using a smooth decay curve, so the
  number degrades gradually and never goes negative.
- 90+ is an A, 75+ a B, 60+ a C, 40+ a D, below 40 an F.

This is what lets a leader finally answer *"are we safer than last week?"* — fix a confirmed
critical and the grade visibly improves.

### 4.3 The differentiator: predicted risk that gets proven

Most tools either **predict** risk or **test** for it. Venery does both and connects them:

1. **Lymer predicts** — it turns a design or codebase into STRIDE threats (status
   `predicted`, which counts only lightly toward the score).
2. **Penthound proves** — an autonomous agent tries to actually exploit issues and writes a
   proof-of-concept it re-runs to verify (status `confirmed`).
3. **Correlation closes the loop** — when a confirmed pentest finding matches a predicted
   threat, the platform can promote the prediction to `confirmed`, so the score jumps from
   "theoretical" weight to "demonstrated" weight.

The matching is deliberately **conservative** (it only links findings that share known
vulnerability keywords) because a wrong "confirmed" is worse than a missed link — and a
human can always edit statuses in Reports.

### 4.4 Safe autonomous pentesting

Penthound is the most powerful and most sensitive piece, so it is sandboxed:

- **One throwaway sandbox per scan** — a Kali container (Docker locally, or a Kubernetes
  pod) that holds the workspace, terminal, browser, and an intercepting proxy.
- The agent works through a **catalog of tools** (terminal, browser, HTTP proxy, file
  editing, Python, web search, note-taking, sub-agent delegation, reporting) and a library
  of **skill playbooks** (recon, specific vulnerability classes, frameworks, cloud, tooling)
  it can load on demand.
- It can **delegate to sub-agents** for parallel work, and it **verifies its own findings**
  by re-executing the proof-of-concept before reporting them.
- Findings can be exported to **DefectDojo** automatically, and pulled into the Venery
  store (and correlated) on demand.

### 4.5 Honest about what's not done

The approach also includes being explicit about gaps. The product is a **complete working
spine**, not a finished platform. The priorities before real exposure are, in order:
**(1) safety** — secure defaults, tighten CORS, lock down sandbox network egress;
**(2) data integrity** — validate inputs, make correlation more precise, make syncs atomic;
**(3) engineering discipline** — CI and broader test coverage; **(4) operability and
coverage** — multi-replica support, cost ceilings, and finishing the read-only modules.
The full, code-grounded plan is in the [Roadmap](roadmap.md).

---

## 5. Who it is for

- **AppSec / product-security engineers** — run threat models and autonomous pentests, then
  triage everything in one Reports view.
- **Security leadership** — get a single posture score and a unified view across design
  and running apps.

## 6. How we will know it works

- **Adoption** — scans and threat models run per week; how many modules a team turns on.
- **Loop efficacy** — what share of predicted threats end up confirmed or refuted, rather
  than left stale.
- **Verification quality** — precision/recall of the proof-of-concept checks against a
  known-vulnerable test app.
- **Posture trend** — does fixing a finding visibly move the score and grade?
- **Time-to-finding** — from a description or repo to the first confirmed vulnerability.

---

*Related: the [architecture](architecture.md) and the full
[documentation index](README.md).*
