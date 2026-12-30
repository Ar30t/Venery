---
name: gitleaks
description: Gitleaks secret scanning for working-tree and git-history credential detection with JSON output for triage
---

# Gitleaks CLI Playbook

Official docs:
- https://github.com/gitleaks/gitleaks
- https://github.com/gitleaks/gitleaks#usage

Canonical syntax:
`gitleaks detect [flags]`

High-signal flags:
- `--source <path>` scan target directory or git repo (default `.`)
- `--report-format json` structured output for automation
- `--report-path <file>` write findings to file
- `--log-level info|debug|warn|error` verbosity
- `--no-git` scan files only, skip git history
- `--verbose` include snippet context in output
- `--redact` redact secret values in reports
- `--config <path>` custom ruleset (`.gitleaks.toml`)
- `--baseline-path <file>` suppress known findings
- `--exit-code 1` fail CI when secrets found (use sparingly in scans)

Agent-safe baseline for automation:
```bash
ART=/workspace/.penthound-source-aware
mkdir -p "$ART"
gitleaks detect --source . --report-format json --report-path "$ART/gitleaks.json" || true
```

Common patterns:
- Working tree only (fast pre-commit style):
  `gitleaks detect --source . --no-git --report-format json --report-path gitleaks-working.json || true`
- Full repo including history:
  `gitleaks detect --source . --report-format json --report-path gitleaks.json || true`
- Scoped subdirectory:
  `gitleaks detect --source ./services/api --report-format json --report-path gitleaks-api.json || true`
- With redaction for safe sharing:
  `gitleaks detect --source . --redact --report-format json --report-path gitleaks-redacted.json || true`

Critical correctness rules:
- Always write JSON to a known artifact path under `/workspace/.penthound-source-aware/`.
- Use `|| true` in agent automation so non-zero exit on findings does not abort the scan thread.
- Pair with `trufflehog` — Gitleaks excels at rule-based patterns; TruffleHog adds verified entropy and git history depth.
- Treat findings as hypotheses; validate whether secrets are live, scoped, and reachable before reporting.

Triage workflow:
1. Parse `report-path` JSON for `RuleID`, `File`, `Line`, `Secret`, `Match`.
2. Prioritize cloud keys (AWS, GCP, Azure), database URLs, JWT signing keys, private keys, webhook secrets.
3. Cross-check `.env.example`, CI configs, mobile bundles, and Terraform state references.
4. Attempt minimal validation (metadata-only API calls) only when in scope; never exfiltrate data.

Failure recovery:
- If scan is slow on large monorepos, scope `--source` to changed paths first (diff scope).
- If too many false positives, use `--baseline-path` or custom `.gitleaks.toml` allowlists documented in wiki notes.
- If binary files dominate noise, exclude build artifacts via config.

If uncertain, query web_search with:
`site:github.com/gitleaks/gitleaks detect <flag>`
