---
name: prowler
description: Exact Prowler command structure for multi-cloud security posture assessment with bounded, read-only scans.
---

# Prowler CLI Playbook

Official docs:
- https://docs.prowler.com/
- https://github.com/prowler-cloud/prowler

Canonical syntax:
`prowler <provider> [flags]`

Providers: `aws`, `azure`, `gcp`, `kubernetes`, `m365`.

Purpose: read-only cloud security posture assessment mapping checks to CIS, NIST, PCI, GDPR, and provider best practices.

High-signal flags:
- `-p, --profile <name>` (AWS) credentials profile; `--region <r>` regions
- `--subscription-ids` (Azure) / `--project-ids` (GCP) scope
- `-c, --checks <id...>` run specific checks; `--checks-file <file>`
- `-s, --services <svc...>` limit to services (e.g., `s3 iam ec2`)
- `--severity <critical high medium low>` filter by severity
- `--compliance <framework>` run a compliance framework (e.g., `cis_2.0_aws`)
- `-M, --output-formats <csv json-ocsf json-asff html>` output formats
- `-o, --output-directory <dir>` and `-F, --output-filename <name>`
- `--status <PASS FAIL MANUAL>` filter results
- `-z, --ignore-exit-code-3` keep exit 0 on failures (useful in CI)
- `--list-checks` / `--list-services` / `--list-compliance` discovery
- `--log-level <level>` verbosity

Agent-safe baseline for automation:
`prowler aws --severity critical high -M json-ocsf csv -o ./prowler-out -z`

Common patterns:
- Full AWS scan with a profile:
  `prowler aws -p audit-profile --region us-east-1 eu-west-1 -M json-ocsf -o ./out`
- Specific services only:
  `prowler aws -s s3 iam ec2 --severity critical high -M csv -o ./out`
- Compliance framework:
  `prowler aws --compliance cis_2.0_aws -M html json-ocsf -o ./out`
- Azure scan:
  `prowler azure --subscription-ids <id> -M json-ocsf -o ./out`
- GCP scan:
  `prowler gcp --project-ids <project> -M json-ocsf -o ./out`
- Kubernetes scan:
  `prowler kubernetes -M json-ocsf -o ./out`
- Only failing critical findings:
  `prowler aws --status FAIL --severity critical -M json-ocsf -o ./out -z`

Critical correctness rules:
- Prowler is read-only/assessment; still requires valid, scoped (least-privilege) credentials/roles.
- Scope with `--services`/`--checks`/`--severity` to keep runs fast and relevant.
- Use machine-readable outputs (`json-ocsf`/`csv`) for automation parsing.
- Use `-z` in pipelines so non-zero exit on findings doesn't break the job.

Usage rules:
- Run with a dedicated read-only audit role/profile.
- Prefer `--compliance` mappings when reporting against a standard.
- Filter `--status FAIL` for actionable triage.

Failure recovery:
- If auth fails, verify the provider profile/credentials and required read permissions.
- If a region/subscription is missing, pass it explicitly.
- If runs are slow, scope `--services`/`--checks` and limit regions.

For provider-specific exploitation context, load skills `aws`, `gcp`, `azure`, `kubernetes`; compare with `scoutsuite`.

If uncertain, query web_search with:
`site:docs.prowler.com <provider> <flag>`
