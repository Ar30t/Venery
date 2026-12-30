---
name: trivy
description: Trivy filesystem and container scanning for dependency CVEs, misconfigurations, and IaC issues with bounded agent-safe flags
---

# Trivy CLI Playbook

Official docs:
- https://aquasecurity.github.io/trivy/latest/docs/
- https://aquasecurity.github.io/trivy/latest/docs/references/configuration/cli/trivy_filesystem/

Canonical syntax:
`trivy fs [flags] <path>`

High-signal flags:
- `--scanners vuln,misconfig,secret,license` select scanner types
- `--format json` structured output
- `--output <file>` write report to file
- `--timeout <duration>` per-scan timeout (e.g. `30m` for large repos)
- `--offline-scan` skip DB update attempts when air-gapped or rate-limited
- `--severity CRITICAL,HIGH,MEDIUM,LOW` filter findings
- `--ignorefile .trivyignore` suppress known false positives
- `--skip-dirs node_modules,.git` reduce noise
- `--skip-files <pattern>` exclude specific files
- `--dependency-tree` show vulnerable dependency paths
- `--pkg-types os,library` scope package types

Agent-safe baseline for repository scans:
```bash
ART=/workspace/.penthound-source-aware
mkdir -p "$ART"
trivy fs --scanners vuln,misconfig --timeout 30m --offline-scan \
  --format json --output "$ART/trivy-fs.json" . || true
```

Common patterns:
- Dependency CVE triage only:
  `trivy fs --scanners vuln --severity CRITICAL,HIGH --format json --output trivy-vuln.json /workspace`
- IaC / misconfiguration pass:
  `trivy fs --scanners misconfig --format json --output trivy-misconfig.json /workspace/deploy`
- Scoped service directory:
  `trivy fs --scanners vuln,misconfig --timeout 10m --format json --output trivy-api.json /workspace/services/api || true`
- Container image scan (when image available in sandbox):
  `trivy image --severity CRITICAL,HIGH --format json --output trivy-image.json myapp:latest || true`
- Kubernetes manifest scan:
  `trivy config --format json --output trivy-k8s.json /workspace/deploy/kubernetes || true`

Critical correctness rules:
- Prefer `--scanners vuln,misconfig` for source-aware triage; run secrets via `gitleaks`/`trufflehog` separately to avoid duplicate noise.
- Always set explicit `--timeout` on large repos (`30m` default in Penthound baseline).
- Use `|| true` in automation — CVE presence alone is not a confirmed exploitable finding.
- Map CVEs to actually reachable code paths before dynamic testing; unfixed transitive deps deep in unused modules are lower priority.

Triage workflow:
1. Sort by severity and whether the vulnerable package is imported at runtime.
2. Check lockfiles (`package-lock.json`, `poetry.lock`, `go.sum`) for pinned versions.
3. Cross-reference `semgrep` and AST findings for sink-adjacent vulnerable libraries.
4. For misconfig: Dockerfile `USER root`, exposed ports, K8s `privileged`, missing resource limits.

Failure recovery:
- If DB update fails, add `--offline-scan` and note stale DB in wiki.
- If scan exceeds timeout, narrow path or add `--skip-dirs`.
- If output is huge, rerun with `--severity CRITICAL,HIGH` only.

If uncertain, query web_search with:
`site:aquasecurity.github.io trivy fs <flag>`
