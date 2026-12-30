---
name: gcp
description: GCP cloud security testing covering metadata SSRF, GCS bucket IAM, Cloud Run, service account keys, and Firebase overlap
---

# GCP Security Testing

Google Cloud Platform exposes credentials through the metadata server, service account keys in repos, misconfigured Cloud Storage buckets, and overly permissive IAM bindings. Pair with `ssrf` for metadata access via application fetchers and `firebase_firestore` when Firebase is in the stack.

## Attack Surface

**Scope**
- Compute Engine metadata at `metadata.google.internal` / `169.254.169.254`
- GKE workload identity and node service accounts
- Cloud Storage (GCS) buckets: uniform bucket-level access, IAM, signed URLs
- Cloud Run, Cloud Functions, App Engine service accounts
- IAM: roles, service accounts, keys, impersonation chains
- Secret Manager, Cloud SQL, BigQuery, Pub/Sub exposure
- Artifact Registry / Container Registry image access
- Firebase / Firestore overlap (see `firebase_firestore`)

**Entry Points**
- SSRF with `Metadata-Flavor: Google` header requirement
- Public or misconfigured GCS buckets from naming leaks or passive OSINT
- Service account JSON keys in git, CI, client bundles
- Cloud Run/Functions with `--allow-unauthenticated`
- Overly broad IAM on default compute service accounts

## High-Value Targets

### Metadata & Credentials

**Compute metadata (requires header)**
```
GET http://metadata.google.internal/computeMetadata/v1/
Header: Metadata-Flavor: Google

GET http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
GET http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email
GET http://metadata.google.internal/computeMetadata/v1/project/project-id
```

**SSRF note:** Many sinks cannot set custom headers. Test:
- Header injection in upstream proxies
- Redirect chains through services that add `Metadata-Flavor`
- GCE metadata via link-local `169.254.169.254` with header

**GKE**
- Workload Identity: projected tokens at `/var/run/secrets/kubernetes.io/serviceaccount/`
- Node service account scopes on legacy clusters
- Metadata accessible from compromised pods — test lateral movement to GCP APIs

### Cloud Storage (GCS)

- Bucket naming: `{project}-backup`, `{company}-assets`, `{env}-logs`
- URLs: `https://storage.googleapis.com/{bucket}/`, `https://{bucket}.storage.googleapis.com/`
- Test anonymous read/list where authorized:
```
curl -sI "https://storage.googleapis.com/{bucket}/"
gsutil ls gs://{bucket}  # when credentials available in scope
```
- Signed URL expiry and method over-permission
- CORS allowing credentialed reads from attacker origins

### IAM & Service Accounts

- JSON key files (`type: service_account`) in repos — validate with `gitleaks`/`trufflehog`
- Roles like `roles/owner`, `roles/editor`, `roles/iam.serviceAccountTokenCreator`
- `iam.serviceAccounts.getAccessToken` enabling impersonation chains
- Default compute SA with broad scopes on VMs and Cloud Run

### Cloud Run / Functions

- Unauthenticated invoke on `--allow-unauthenticated` services
- Environment variables leaking API keys and DB connection strings
- Ingress settings: `internal` vs `all` misconfiguration
- Service account attached to function with excessive IAM

## Methodology

1. **Enumerate** project IDs, bucket names, and SA emails from source, DNS, and passive OSINT.
2. **Metadata path** — if SSRF exists, prioritize token endpoint with required header.
3. **Storage** — test list/read on discovered buckets; check object ACL vs bucket IAM.
4. **Keys** — triage leaked JSON keys; determine scope via tokeninfo (minimal, in-scope).
5. **Serverless** — map Cloud Run/Function URLs; test auth bypass and env disclosure.
6. **Cross-cloud** — apps on AWS/Azure may still reference GCS/Firebase; do not assume single provider.

## Validation

- Confirm bucket/object access with minimal read (HEAD/list) not bulk exfiltration.
- Metadata token retrieval must show limited scope and tie to reachable SSRF sink.
- Distinguish public-by-design buckets (static assets) from accidental exposure.
- Document service account email and roles when impersonation is proven.

## Reporting

- Include project ID, bucket name, SA email, and exact IAM binding or metadata path.
- Note header requirements for metadata SSRF — aids remediation (IMDS hardening, VPC-SC).
- Link related findings: SSRF → metadata → GCS lateral movement chains.

## Related Skills

- `ssrf` — metadata header requirements and bypass patterns
- `aws`, `azure` — multi-cloud targets
- `firebase_firestore` — Firebase/GCP identity overlap
- `kubernetes` — GKE-specific testing
- `passive_osint` — bucket name discovery
