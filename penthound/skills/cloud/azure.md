---
name: azure
description: Azure cloud security testing covering IMDS/MSI, blob storage, App Service, Entra ID apps, and Key Vault exposure
---

# Azure Security Testing

Microsoft Azure exposes credentials through the Instance Metadata Service (IMSI), managed identities, misconfigured blob containers, App Service deployment artifacts, and Entra ID (Azure AD) application misconfigurations. Pair with `ssrf` for metadata token retrieval and `oauth_oidc` for Entra OAuth flows.

## Attack Surface

**Scope**
- IMDS at `169.254.169.254` with `Metadata: true` header
- Managed identities (system-assigned and user-assigned) on VMs, App Service, Functions, AKS
- Azure Blob Storage, File Shares, Queue, Table storage
- App Service / Functions: Kudu (SCM), deployment credentials, managed identity
- Entra ID: app registrations, service principals, consent, redirect URIs
- Key Vault, Azure SQL, Cosmos DB, Service Bus
- Azure DevOps pipelines, ARM/Bicep templates, Terraform state

**Entry Points**
- SSRF to IMDS OAuth token endpoint
- Public blob containers (`$web`, `$logs`, backup containers)
- Leaked connection strings and SAS tokens in repos/CI
- Over-permissive managed identity role assignments
- App registration secrets in client apps; implicit grant misconfigurations

## High-Value Targets

### Instance Metadata (IMDS)

**Instance metadata**
```
GET http://169.254.169.254/metadata/instance?api-version=2021-02-01
Header: Metadata: true

GET http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/
Header: Metadata: true
```

**Managed Identity token**
```
GET http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://vault.azure.net
Header: Metadata: true
```

SSRF sinks that cannot set `Metadata: true` may fail — test header injection, SSRF via Azure-internal services, and link-local bypasses documented in `ssrf`.

### Blob Storage

- URLs: `https://{account}.blob.core.windows.net/{container}/{blob}`
- Public container listing: `https://{account}.blob.core.windows.net/{container}?restype=container&comp=list`
- Common containers: `$web`, `backup`, `logs`, `dev`, `staging`
- SAS tokens: excessive permissions (`sp=rwdlac`), long expiry, overly broad resource scope
- Static websites on `$web` container

### App Service

- Kudu/SCM: `https://{app}.scm.azurewebsites.net/`
- `.git` exposure, `web.config`, `applicationHost.xdt` leaks
- Environment variables via misconfigured `/api/settings` or debug endpoints
- Managed identity token from app context after RCE/SSRF
- Deployment slots sharing secrets across prod/staging

### Entra ID (Azure AD)

- App registration: redirect URI validation, implicit/hybrid flows
- Client secrets in mobile/SPA bundles (should use PKCE/public client)
- API permissions: `Directory.ReadWrite.All`, `User.ReadWrite.All`, admin consent grants
- Multi-tenant apps accepting tokens from unexpected tenants
- Link `oauth_oidc` and `auth0` when third-party IdP wraps Entra

### Key Vault

- Overly permissive access policies or RBAC (`Key Vault Secrets Officer`)
- Secrets referenced in ARM templates committed to git
- SSRF/MSI token with `https://vault.azure.net` resource scope

## Methodology

1. **Fingerprint** Azure usage: `*.azurewebsites.net`, `*.blob.core.windows.net`, `login.microsoftonline.com` in auth flows.
2. **IMDS** — if SSRF, test identity token with `Metadata: true` for management, vault, storage resources.
3. **Storage** — enumerate account names from OSINT; test anonymous blob/container access.
4. **App Service** — probe SCM, debug endpoints, and `.git`; review CORS and auth on API routes.
5. **Entra** — map OAuth app IDs, redirect URIs, and scope grants from source and traffic.
6. **Secrets** — triage connection strings (`DefaultEndpointsProtocol=`) via `gitleaks`/`trufflehog`.

## Validation

- Blob access: confirm with HEAD/list only; distinguish CDN-public vs accidental ACL.
- MSI tokens: decode JWT claims for `appid`, `oid`, audience; verify reachable API actions in scope.
- Entra issues require proof of cross-tenant or privilege escalation, not just app ID discovery.

## Reporting

- Include subscription hints, storage account, app name, and exact metadata URL used.
- Document required headers for IMDS SSRF remediation guidance.
- Chain findings: SSRF → MSI token → Key Vault/Storage access.

## Related Skills

- `ssrf` — Azure metadata header requirements
- `aws`, `gcp` — multi-cloud environments
- `oauth_oidc`, `auth0`, `saml` — enterprise SSO
- `subdomain_takeover` — Azure CDN, App Service, Traffic Manager CNAME targets
- `kubernetes` — AKS workload identity
