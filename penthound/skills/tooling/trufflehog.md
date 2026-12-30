---
name: trufflehog
description: TruffleHog secret scanning for git history and filesystem entropy-based credential detection with JSON output
---

# TruffleHog CLI Playbook

Official docs:
- https://github.com/trufflesecurity/trufflehog
- https://docs.trufflesecurity.com/trufflehog

Canonical syntax:
`trufflehog filesystem [flags] <path>`

High-signal flags:
- `--json` JSONL/JSON output for automation
- `--no-update` skip self-update checks in CI/sandbox
- `--no-verification` skip live API verification of secrets (safer in pentest scope)
- `--include-detectors <names>` restrict detector set
- `--exclude-detectors <names>` skip noisy detectors
- `--since-commit <sha>` limit git history depth
- `--branch <name>` scan specific branch
- `--fail` exit non-zero on findings (avoid in agent loops)
- `--print-avg-detector-time` debug slow detectors

Git repository scan:
`trufflehog git file://. --json --no-update > trufflehog-git.json`

Agent-safe baseline for filesystem + git:
```bash
ART=/workspace/.penthound-source-aware
mkdir -p "$ART"
trufflehog filesystem --no-update --json --no-verification . > "$ART/trufflehog.json" 2>/dev/null || true
```

Common patterns:
- Full repo filesystem scan:
  `trufflehog filesystem --no-update --json --no-verification . > trufflehog-fs.json || true`
- Git history only:
  `trufflehog git file://. --json --no-update --no-verification > trufflehog-git.json || true`
- Recent commits only:
  `trufflehog git file://. --since-commit HEAD~50 --json --no-update > trufflehog-recent.json || true`
- Scoped path:
  `trufflehog filesystem --no-update --json --no-verification ./apps/mobile > trufflehog-mobile.json || true`

Critical correctness rules:
- Use `--no-verification` during passive triage unless explicit authorization exists for live credential validation.
- Always redirect output to artifact files; stdout JSON can be large.
- Complement `gitleaks` — TruffleHog finds high-entropy and vendor-specific keys Gitleaks rules may miss.
- Deleted-but-in-history secrets still matter for breach assessment and rotation urgency.

Triage workflow:
1. Deduplicate against `gitleaks.json` findings.
2. Prioritize verified or high-confidence detector hits (AWS, GCP, GitHub PAT, Slack, Stripe).
3. Trace secret usage in source — hardcoded vs. example/placeholder.
4. Check whether the same secret appears in deployed client bundles or CI logs.

Failure recovery:
- If git scan is slow, use `--since-commit` with diff-scope baseline SHA.
- If detectors hang, exclude noisy ones with `--exclude-detectors`.
- If `--no-update` fails on old binary, note version in wiki and fall back to `gitleaks` only.

If uncertain, query web_search with:
`site:docs.trufflesecurity.com trufflehog filesystem`
