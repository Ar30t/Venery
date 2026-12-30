---
name: scoutsuite
description: Exact Scout Suite command structure for multi-cloud configuration auditing with read-only, scoped runs.
---

# Scout Suite CLI Playbook

Official docs:
- https://github.com/nccgroup/ScoutSuite
- https://github.com/nccgroup/ScoutSuite/wiki

Canonical syntax:
`scout <provider> [flags]`

Providers: `aws`, `azure`, `gcp`, `aliyun`, `oci`.

Purpose: read-only multi-cloud configuration auditing producing an offline HTML report (plus JSON) of risky settings.

High-signal flags:
- AWS: `-p, --profile <name>`, `--access-keys`, `--regions <r,...>`
- Azure: `--cli` (use az CLI auth), `--service-principal`, `--subscription-ids`
- GCP: `--service-account <keyfile>`, `--user-account`, `--project-id <id>`
- `--services <svc...>` / `--skip <svc...>` scope services
- `--report-dir <dir>` output directory; `--report-name <name>`
- `--no-browser` do not auto-open the report
- `--max-rate <n>` API calls/sec cap
- `--result-format <json|sqlite>` raw results format
- `--force` overwrite existing report
- `--ruleset <file>` custom ruleset
- `--exceptions <file>` suppress known/accepted findings

Agent-safe baseline for automation:
`scout aws -p audit-profile --no-browser --report-dir ./scout-out --max-rate 10`

Common patterns:
- AWS with a profile:
  `scout aws -p audit-profile --regions us-east-1,eu-west-1 --no-browser --report-dir ./scout-out`
- AWS with explicit keys (env or prompt):
  `scout aws --access-keys --no-browser --report-dir ./scout-out`
- Azure via CLI auth:
  `scout azure --cli --no-browser --report-dir ./scout-out`
- GCP with a service account key:
  `scout gcp --service-account sa.json --project-id my-project --no-browser --report-dir ./scout-out`
- Limit to specific services:
  `scout aws -p audit-profile --services s3 iam ec2 --no-browser --report-dir ./scout-out`
- Apply exceptions/custom ruleset:
  `scout aws -p audit-profile --ruleset custom.json --exceptions accepted.json --no-browser`

Critical correctness rules:
- Read-only auditing, but requires valid least-privilege credentials for the provider.
- Use `--no-browser` and `--report-dir` for headless/automation runs.
- Scope with `--services`/`--skip` and cap with `--max-rate` to avoid throttling.
- Parse the generated JSON (in the report dir) for automation, not the HTML.

Usage rules:
- Run with a dedicated read-only role/account.
- Use `--exceptions` to suppress accepted-risk findings and reduce noise.
- Keep regions/subscriptions/projects explicit for predictable scope.

Failure recovery:
- If auth fails, verify provider credentials and required read permissions.
- If throttled, lower `--max-rate`.
- If the report is empty/partial, check service permissions and re-run with `--force`.

For provider-specific exploitation context, load skills `aws`, `gcp`, `azure`; compare with `prowler`.

If uncertain, query web_search with:
`site:github.com nccgroup/ScoutSuite wiki <provider>`
