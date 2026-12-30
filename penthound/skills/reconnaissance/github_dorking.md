---
name: github_dorking
description: GitHub reconnaissance and dorking for leaked secrets, credentials, internal info, and source exposure
---

# GitHub Dorking & Recon

GitHub (and other code hosts) frequently leak an organization's secrets, internal hostnames, and source code through public repos, forks, gists, commit history, and employee accounts. Systematic GitHub recon surfaces credentials and architecture details that enable direct compromise. Combine search dorking with secret-scanning tools.

## Attack Surface

**Where leaks live**
- Org public repos, archived repos, and their full commit history
- Employee personal repos and gists (often where real secrets land)
- Forks of private/internal repos
- Issues, PRs, wikis, CI config, and `.github/workflows`
- Deleted files still present in git history; old commits with rotated-but-reused secrets

## Reconnaissance Targets

- API keys/tokens (cloud, SaaS, payment, internal)
- Database connection strings and credentials
- Private keys (SSH, TLS, signing), `.env` files
- Internal hostnames, endpoints, and architecture
- Hardcoded passwords, JWT secrets, OAuth client secrets
- CI/CD secrets and deployment configs

## Search Dorking

**Find the org's footprint**
- Org page → repos, members; pivot to members' personal repos/gists
- Search `org:TargetOrg`, and by domain `"target.com"`, internal product names

**High-signal search queries** (GitHub code search / web search)
```
org:TargetOrg password
org:TargetOrg api_key OR apikey OR secret OR token
"target.com" AWS_SECRET_ACCESS_KEY
"target.com" filename:.env
"target.internal"
filename:.npmrc _auth
filename:wp-config.php DB_PASSWORD
extension:pem private
"target.com" jdbc:mysql password
filename:credentials aws_access_key_id
```
- Pivot on unique strings: internal domains, S3 bucket names, error messages, employee emails
- Check commit history and individual commits (`?q=...&type=commits`), not just current files

## Tooling

- **trufflehog** (load skill `trufflehog`): scan repos/orgs/commit history for verified secrets
  - `trufflehog github --org=TargetOrg --only-verified`
  - `trufflehog git https://github.com/org/repo --only-verified`
- **gitleaks** (load skill `gitleaks`): regex/entropy secret detection across history
  - `gitleaks detect --source=. --report-format json`
- GitHub code search API / web UI for dorking; gh CLI for enumeration
- Pivot found secrets to validate (cloud STS, API whoami) — only what's authorized

## Methodology

1. **Map the org** - Repos (incl. archived/forks), members, then members' personal repos/gists
2. **Dork searches** - Run high-signal queries scoped to org and domains; pivot on unique strings
3. **History scan** - Run trufflehog/gitleaks across repos AND full commit history
4. **Validate secrets** - Confirm whether found credentials are live (authorized validation only)
5. **Architecture intel** - Collect internal hostnames, endpoints, tech from code/CI
6. **Employee pivot** - Personal accounts often leak org secrets in side projects
7. **Document & report** - Provide repo, commit, file, and redacted secret with validation status

## Validation

1. Show the exact repo/commit/file and the (redacted) secret
2. Where authorized, demonstrate the secret is live (e.g., valid API/whoami call) without abusing it
3. Note exposure scope (public vs limited) and history persistence (still in old commits)
4. Recommend rotation, not just removal (history retains deleted secrets)

## False Positives

- Example/placeholder secrets (`xxxx`, `your-api-key-here`, test fixtures)
- Already-rotated/revoked credentials (validate before claiming impact)
- Public-by-design tokens (e.g., publishable/public client keys)
- Secrets in clearly-fake test data
- Third-party code not belonging to the target org

## Impact

- Direct compromise via live cloud/SaaS/database credentials
- Source code exposure revealing further vulnerabilities and internal logic
- Architecture intelligence enabling targeted attacks
- Supply-chain risk via CI/CD secrets and tokens

## Pro Tips

1. Commit history is where the gold is — current files are often cleaned, old commits are not
2. Employee personal repos and gists leak org secrets more than the org's own repos
3. Always validate secrets (authorized) before reporting; rotated keys aren't findings
4. Pivot on unique strings (internal domains, bucket names) to find related leaks
5. Removal isn't enough — secrets persist in history; recommend rotation
6. Use trufflehog `--only-verified` to cut noise to live secrets
7. Pair with `passive_osint`, `trufflehog`, and `gitleaks`

## Summary

Public code hosts continuously leak an organization's secrets and internals through repos, gists, forks, and especially commit history and employee accounts. Combine targeted dorking with history-aware secret scanning, validate findings before reporting, and recommend rotation since deleted secrets live on in git history.
