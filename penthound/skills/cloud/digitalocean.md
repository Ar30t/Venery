---
name: digitalocean
description: DigitalOcean security testing for Spaces exposure, token/key leakage, metadata SSRF, and droplet/App Platform misconfig
---

# DigitalOcean

Security testing for DigitalOcean (DO) environments: Droplets, Spaces (S3-compatible object storage), App Platform, Managed Databases, Kubernetes (DOKS), and the API. Focus on exposed Spaces buckets, leaked API tokens/Spaces keys, the droplet metadata service (SSRF target), and over-broad access.

## Attack Surface

**Services**
- Droplets (VMs) and the metadata service (`169.254.169.254`)
- Spaces: S3-compatible object storage (`<region>.digitaloceanspaces.com`, CDN endpoints)
- App Platform (managed app hosting), Functions
- Managed Databases (Postgres/MySQL/Redis), DOKS (Kubernetes)
- API (`api.digitalocean.com`) with Personal Access Tokens (PAT)

**Credentials**
- DO API PAT (full account control), Spaces access key/secret (S3-style), SSH keys

## High-Value Targets

- Public/misconfigured Spaces buckets
- Leaked DO PAT (full account takeover) or Spaces keys
- Droplet metadata service reachable via SSRF (user-data with secrets)
- Managed DBs exposed to `0.0.0.0/0`
- App Platform env vars / build logs leaking secrets

## Reconnaissance

```
# Spaces (S3-compatible) — enumerate like S3
https://<space-name>.<region>.digitaloceanspaces.com/
https://<space-name>.<region>.digitaloceanspaces.com/?list-type=2
# Metadata service (from inside a droplet / via SSRF)
http://169.254.169.254/metadata/v1/
http://169.254.169.254/metadata/v1/user-data
http://169.254.169.254/metadata/v1.json
```
- Find Spaces names in client bundles, DNS, CDN URLs; PATs/keys in repos (load skill `github_dorking`)
- DO PAT format and Spaces keys (`DO00...`) are searchable patterns

## Key Vulnerabilities

### Spaces (Object Storage) Exposure

- Public-read buckets exposing files; public listing enabled
- Overly permissive bucket policies / ACLs
- Predictable object keys → IDOR on private-ish objects (load skill `idor`)
- CORS misconfig on Spaces; CDN caching of sensitive objects
- Use S3-compatible tooling (`aws s3 --endpoint-url`) against Spaces

### Credential Leakage

- DO PAT leaked in code/CI/client → full account control via the API (load skill `github_dorking`)
- Spaces access key/secret leaked → full object storage access
- SSH keys, DB credentials in user-data or App Platform env

### Metadata Service SSRF

- `169.254.169.254/metadata/v1/` reachable via app SSRF (load skill `ssrf`)
- `user-data` often contains provisioning scripts with secrets/credentials
- No token requirement (unlike AWS IMDSv2) → simpler to abuse if SSRF exists

### Managed Database & Network

- Databases with trusted sources set to `0.0.0.0/0` (internet-exposed)
- Default/weak DB credentials; no TLS enforced
- Cloud firewall rules too permissive on droplets

### App Platform & DOKS

- Build/runtime logs leaking secrets; env vars exposed
- DOKS clusters with weak RBAC / exposed API (load skill `kubernetes`)
- Functions with over-broad permissions or secret leakage

## Testing Methodology

1. **Discover assets** - Spaces names, droplet IPs, App Platform URLs, DB endpoints
2. **Credential hunt** - PATs/Spaces keys in code/CI/client (load skill `github_dorking`)
3. **Spaces audit** - Public access, listing, ACLs, CORS, object enumeration
4. **Metadata SSRF** - From any app SSRF, hit the metadata service and `user-data`
5. **Database/network** - Exposure to the internet, weak creds, TLS
6. **App Platform/DOKS** - Secret leakage, RBAC, cluster exposure
7. **Validate creds** - If a PAT/key is found, confirm scope (authorized, read-only)

## Validation

1. For Spaces, show unauthenticated read/list of a (redacted) private-intended object
2. For credentials, demonstrate API/storage access (read-only proof) with the found token
3. For SSRF, show metadata/user-data retrieval via the vulnerable app
4. Document asset, endpoint, and exact requests

## False Positives

- Spaces buckets intended to be public (CDN assets) with no sensitive data
- Keys that are already revoked/rotated (validate first)
- Metadata service unreachable (no SSRF / network policy blocking)
- Databases restricted to specific trusted sources with TLS
- Public client identifiers mistaken for secrets

## Impact

- Full account takeover via a leaked DO PAT
- Mass data exposure through public/enumerable Spaces
- Secret theft via metadata `user-data` SSRF
- Database compromise via internet-exposed managed DBs

## Pro Tips

1. Treat Spaces exactly like S3 — use `aws s3 --endpoint-url=https://<region>.digitaloceanspaces.com`
2. The metadata service has no token requirement, so any SSRF that reaches it leaks user-data secrets
3. A leaked DO PAT is total account compromise — hunt them in code/CI first
4. `user-data` provisioning scripts routinely embed credentials
5. Check managed DB "trusted sources" for `0.0.0.0/0`
6. Validate found keys (read-only) before reporting; rotated keys aren't findings
7. Pair with `ssrf`, `idor`, `github_dorking`, and `kubernetes` (DOKS)

## Summary

DigitalOcean risk centers on S3-compatible Spaces exposure, leaked PATs/Spaces keys, and a token-less metadata service that any SSRF can mine for secrets. Audit Spaces like S3, hunt leaked credentials, lock down managed databases, and ensure apps cannot reach the metadata endpoint.
