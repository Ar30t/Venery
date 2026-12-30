---
name: oracle_cloud
description: Oracle Cloud Infrastructure (OCI) security testing for Object Storage exposure, IAM policy gaps, metadata SSRF, and instance principals
---

# Oracle Cloud Infrastructure (OCI)

Security testing for Oracle Cloud Infrastructure. OCI's model centers on compartments, IAM policies (a custom policy language), Object Storage buckets and pre-authenticated requests (PARs), instance principals, and the instance metadata service. Focus on public buckets/PAR leakage, over-broad IAM policies, and metadata SSRF yielding instance-principal credentials.

## Attack Surface

**Services**
- Compute instances + instance metadata service (`169.254.169.254/opc/v2/`)
- Object Storage: buckets, objects, pre-authenticated requests (PARs)
- IAM: compartments, groups, dynamic groups, policies (statement language)
- OKE (Kubernetes), Functions, Autonomous Database, API Gateway
- Vault/KMS for secrets

**Credentials / Principals**
- API signing keys (user OCID + key), instance principals, resource principals, PAR URLs, auth tokens

## High-Value Targets

- Public Object Storage buckets / leaked PAR URLs (PARs embed access, no auth)
- Over-broad IAM policies (`allow any-user`, `allow group X to manage all-resources`)
- Metadata service reachable via SSRF (instance-principal certs/keys)
- Leaked API signing keys / auth tokens
- Dynamic groups with loose matching rules → privilege escalation

## Reconnaissance

```
# Object Storage (namespace + bucket)
https://objectstorage.<region>.oraclecloud.com/n/<namespace>/b/<bucket>/o/
https://objectstorage.<region>.oraclecloud.com/n/<namespace>/b/<bucket>/o?fields=name
# Pre-authenticated request (if leaked) — direct object access, no auth
https://objectstorage.<region>.oraclecloud.com/p/<PAR-token>/n/<ns>/b/<bucket>/o/<obj>
# Instance metadata (from instance / via SSRF) — v2 requires Authorization: Bearer Oracle
http://169.254.169.254/opc/v2/instance/
http://169.254.169.254/opc/v2/identity/cert.pem
```
- Hunt PAR URLs, signing keys, auth tokens in code/CI/client (load skill `github_dorking`)
- Buckets are namespaced; find namespace + bucket names in app/CDN config

## Key Vulnerabilities

### Object Storage & PAR Exposure

- Buckets set to public visibility exposing/listing objects
- Leaked PAR URLs grant direct, unauthenticated object access until expiry (no further auth)
- PARs with overly broad scope (whole bucket) or long/no expiry
- Predictable object names → enumeration (load skill `idor`)

### IAM Policy Misconfiguration

- Broad statements: `allow any-user to ...`, `allow group X to manage all-resources in tenancy`
- Cross-compartment access via overly general policies
- Dynamic group matching rules too loose (any instance in a compartment gets privileges)
- Privilege escalation through policy + dynamic-group chains

### Metadata Service SSRF → Instance Principals

- `169.254.169.254/opc/v2/` reachable via app SSRF (load skill `ssrf`)
- v2 requires `Authorization: Bearer Oracle` header — if the SSRF sink can set headers, instance-principal certs/keys are obtainable
- Instance principal → OCI API actions per the instance's dynamic-group policies
- `user-data`/cloud-init metadata may contain secrets

### Credential Leakage

- API signing keys + user OCID leaked → full user-scoped API access (load skill `github_dorking`)
- Auth tokens (e.g., for Object Storage Swift/S3 compat) leaked
- Secrets outside Vault (in instance metadata, code, env)

### OKE / Functions / Database

- OKE clusters with weak RBAC / exposed API (load skill `kubernetes`)
- Functions with over-broad resource-principal permissions
- Autonomous DB exposed / weak credentials; mTLS wallet leakage

## Testing Methodology

1. **Discover assets** - Namespace/bucket names, instance IPs, API Gateway URLs, OKE
2. **Credential/PAR hunt** - Signing keys, auth tokens, PAR URLs in code/CI/client
3. **Object Storage** - Public buckets, listing, PAR scope/expiry, object enumeration
4. **Metadata SSRF** - From app SSRF, reach `/opc/v2/` (with the required header) for instance principals
5. **IAM review** - Policy statements and dynamic-group rules for over-broad grants
6. **OKE/Functions/DB** - RBAC, resource-principal scope, DB exposure
7. **Validate** - If keys/principals obtained, confirm scope (authorized, read-only)

## Validation

1. For storage/PAR, show unauthenticated read/list of a (redacted) sensitive object
2. For credentials/principals, demonstrate scoped OCI API access (read-only proof)
3. For SSRF, show metadata/instance-principal retrieval via the vulnerable app
4. Document compartment, bucket/namespace, endpoints, and exact requests

## False Positives

- Buckets/PARs intended to be public (non-sensitive assets) with short scoped expiry
- Keys/tokens already rotated/revoked (validate first)
- Metadata v2 unreachable because the SSRF sink can't set the required header
- Least-privilege IAM policies scoped to specific compartments/resources
- Tightly-matched dynamic groups

## Impact

- Mass data exposure via public buckets / leaked PARs
- Tenancy/compartment compromise via over-broad IAM and leaked keys
- Instance-principal credential theft through metadata SSRF
- Database and cluster compromise via exposure/RBAC gaps

## Pro Tips

1. PAR URLs are bearer access — a single leaked PAR exposes objects with no further auth
2. OCI metadata v2 needs `Authorization: Bearer Oracle`; SSRF only wins if it can set that header (v1 is simpler if enabled)
3. IAM is policy-language based — read statements carefully for `any-user`/`manage all-resources`
4. Loose dynamic-group rules are a quiet privilege-escalation path for instance principals
5. Buckets are namespaced — you need the tenancy namespace plus bucket name to enumerate
6. Validate found keys/principals (read-only) before reporting
7. Pair with `ssrf`, `idor`, `github_dorking`, and `kubernetes` (OKE)

## Summary

OCI risk concentrates in public Object Storage and leaked PARs, over-broad IAM policies and dynamic groups, and a metadata service that SSRF can mine for instance-principal credentials. Lock buckets and scope PARs tightly, enforce least-privilege policies and precise dynamic-group rules, and keep apps away from the metadata endpoint.
