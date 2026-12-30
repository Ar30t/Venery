---
name: hashicorp_vault
description: HashiCorp Vault security testing for auth method misconfig, policy gaps, exposure, and secret/token leakage
---

# HashiCorp Vault

Security testing for HashiCorp Vault deployments. Vault is the secrets trust anchor, so misconfigured auth methods, over-broad policies, exposed/unsealed instances, and leaked tokens translate directly into mass credential compromise. Focus on exposure, authentication method weaknesses, policy least-privilege, and token handling.

## Attack Surface

**Service**
- API port 8200 (HTTPS), `/v1/` REST API
- Seal/unseal state, root token, recovery keys
- Auth methods: token, AppRole, Kubernetes, AWS/GCP/Azure IAM, JWT/OIDC, LDAP, userpass, GitHub
- Secret engines: KV v1/v2, database, PKI, transit, AWS/cloud dynamic secrets
- Policies (HCL) and namespaces (Enterprise)

## High-Value Targets

- Unsealed Vault exposed to the network
- Leaked root token or recovery keys
- AppRole `role_id`/`secret_id` leakage in code/CI
- Over-broad policies (`path "*"` with `capabilities = ["sudo"]`)
- Misconfigured Kubernetes/cloud auth allowing token minting

## Reconnaissance

```
GET https://<target>:8200/v1/sys/health     # sealed/initialized/standby
GET https://<target>:8200/v1/sys/seal-status
GET https://<target>:8200/v1/auth/token/lookup-self   # with a token
GET https://<target>:8200/ui/                # web UI
```
- `vault status`, `vault token lookup` (with creds)
- Source/CI scan: `VAULT_TOKEN`, `role_id`, `secret_id`, `VAULT_ADDR`, `.vault-token`
- Version disclosure via `sys/health`/UI for CVE mapping

## Key Vulnerabilities

### Exposure & Seal State

- Unsealed Vault reachable from untrusted networks
- Unauthenticated `sys/health`/`sys/seal-status` info (low) but reveals state for targeting
- Web UI exposed publicly
- Audit logs disabled (no detection)

### Token & Key Leakage

- Root token not revoked after setup; root token in env/logs/CI
- Recovery/unseal keys stored together or in repos
- Long-TTL / non-renewable-but-never-revoked tokens
- Tokens in client-readable locations, container env, or CI logs (load skill `information_disclosure`)

### Auth Method Misconfiguration

- **AppRole**: `secret_id` bound too loosely (no CIDR/secret_id_bound), `role_id`+`secret_id` leaked → token minting
- **Kubernetes**: service account bound too broadly; any pod can authenticate to sensitive roles; `bound_service_account_names: ["*"]`
- **AWS/GCP/Azure IAM**: trust on overly broad principals/accounts
- **JWT/OIDC**: missing `bound_audiences`/`bound_claims` → token from any matching IdP
- **userpass/LDAP**: weak passwords, no MFA

### Policy / Authorization Gaps

- Over-broad paths and capabilities (`sudo`, `*` paths)
- Default policy granting more than intended
- Cross-namespace access (Enterprise) misconfig
- Read access to secret engines beyond need → mass secret read

### Secret Engine Abuse

- KV secrets readable by over-broad policies
- PKI engine allowing arbitrary cert issuance (impersonation)
- Database/cloud dynamic engines minting privileged credentials
- Transit engine used to decrypt data without proper authz

### Known CVEs

- Fingerprint version; check for policy bypass, auth, SSRF, and path-handling CVEs

## Testing Methodology

1. **Discover & state** - `sys/health`/`seal-status`; UI exposure; version
2. **Token hygiene** - Hunt leaked tokens/role_id/secret_id in code/CI/env; test `lookup-self`/capabilities
3. **Auth methods** - Review AppRole/K8s/cloud/JWT bindings for over-broad trust
4. **Policy review** - Enumerate accessible paths and capabilities with available tokens
5. **Secret access** - Determine which engines/paths are readable; sample (read-only, authorized)
6. **PKI/dynamic** - Test for arbitrary issuance / privileged dynamic creds
7. **CVEs** - Map version to known issues

## Validation

1. For exposure, show unsealed/reachable Vault (state proof)
2. For leakage, demonstrate authenticating with a found token/role credential
3. For policy gaps, show access to secrets/paths beyond the principal's need (redacted)
4. Document auth method, policy, paths, and exact API calls

## False Positives

- Sealed Vault / network-restricted to trusted clients
- Least-privilege policies scoping paths and capabilities tightly
- AppRole with CIDR/secret_id bindings; K8s auth with specific SA/namespace bounds
- JWT/OIDC with enforced `bound_audiences`/`bound_claims`
- Root token revoked; short-TTL renewable tokens with audit logging

## Impact

- Mass compromise of all stored secrets and dynamically-minted credentials
- Impersonation via PKI cert issuance; cloud/database privilege escalation
- Full environment takeover from a single leaked token or broad policy

## Pro Tips

1. A leaked root token or recovery keys is total compromise — hunt them in CI/env/repos first
2. AppRole `role_id`+`secret_id` in code is a common, high-impact token-minting path
3. Kubernetes auth with `bound_service_account_names: ["*"]` lets any pod escalate
4. JWT/OIDC roles missing `bound_audiences`/`bound_claims` accept tokens from anywhere
5. Enumerate your token's actual capabilities — over-broad policies are the core finding
6. PKI and dynamic secret engines turn read access into credential minting
7. Pair with `information_disclosure` and cloud skills (`aws`/`gcp`/`kubernetes`)

## Summary

Vault centralizes secrets, so any leaked token, over-broad policy, or loosely-bound auth method can expose everything it protects. Keep Vault sealed/network-restricted, revoke the root token, enforce least-privilege policies and tightly-bound auth methods, and audit token issuance continuously.
