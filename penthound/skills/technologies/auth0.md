---
name: auth0
description: Auth0 tenant security testing covering SPA/native misconfig, Management API scopes, Rules/Actions, and token audience validation
---

# Auth0

Security testing for applications using Auth0 as identity provider. Focus on client misconfigurations, weak callback/logout controls, Management API over-permission, Rules/Actions injecting unsafe logic, and JWT audience/issuer validation gaps. Pair with `oauth_oidc` for generic OAuth/OIDC flows and `authentication_jwt` for token manipulation.

## Attack Surface

**Tenant Components**
- Applications: SPA, Regular Web, Native, Machine-to-Machine (M2M)
- APIs: custom API identifiers (`audience`), scopes, RBAC
- Connections: database, social, enterprise SAML/OIDC
- Rules (legacy) and Actions (post-login, pre-user-registration, etc.)
- Organizations (B2B) and role assignments
- Custom domains vs `{tenant}.auth0.com`
- Management API (`/api/v2/`)

**Client-Side Exposure**
- SPA `client_id` (public) vs leaked `client_secret` (critical on SPA/native)
- Auth0 Lock / Auth0.js configuration in bundles
- `audience`, `scope`, `redirect_uri` in frontend source
- PKCE usage on public clients

**Token Flows**
- Authorization Code + PKCE (expected for SPA)
- Implicit/hybrid (deprecated, still misconfigured)
- Resource Owner Password Grant (ROPG) — high risk
- Client Credentials (M2M)
- Refresh token rotation and reuse detection

## High-Value Targets

### Application Configuration

- **Callback URLs** — open redirects, wildcard `*` entries, `http://` on production apps
- **Allowed Logout URLs** — open redirect after logout
- **Allowed Web Origins / CORS** — credentialed cross-origin token access
- **Application Login URI** — phishing and session fixation vectors
- **Grant types enabled** — ROPG, implicit, client credentials on wrong app types

### Token Validation (Application Backend)

- Missing or loose `aud` validation (accepting wrong API identifier)
- Missing `iss` check (`https://{tenant}.auth0.com/` or custom domain)
- `alg:none`, RS256→HS256 confusion if app uses client secret as HMAC key
- Not validating `azp` (authorized party) on access tokens
- Ignoring `org_id` in B2B multi-tenant apps

### Management API

- M2M apps with `read:users`, `update:users`, `create:users`, `delete:users`
- `read:client_keys`, `update:clients` enabling tenant takeover
- Leaked Management API tokens in CI, server env, or logs
- Test scope boundaries: can low-privilege M2M read all users?

### Rules and Actions

- Rules injecting admin roles based on email domain without verification
- Actions calling external webhooks with user PII
- Unsafe `context.accessToken` / `context.idToken` mutations
- Hardcoded secrets in Rule/Action code (visible to tenant admins — check leaked exports)

### Enterprise Connections

- SAML/OIDC misconfig: unsigned assertions, weak signature validation
- Home realm discovery leaking internal IdP names
- Account linking merging attacker social identity to victim account

## Reconnaissance

**Discover tenant**
```
# From login redirect
https://{tenant}.auth0.com/authorize?client_id=...&redirect_uri=...&response_type=code&scope=openid
# Well-known
https://{tenant}.auth0.com/.well-known/openid-configuration
https://{tenant}.auth0.com/.well-known/jwks.json
```

**Source-aware**
- Search repos for `auth0.com`, `AUTH0_DOMAIN`, `AUTH0_CLIENT_SECRET`, `AUTH0_AUDIENCE`
- Mobile apps: decompile for client secrets and audience values

## Methodology

1. Map all Auth0 applications and APIs from config, traffic, and source.
2. Test redirect URI validation — subdomain tricks, path traversal, open redirect chaining.
3. Validate backend JWT checks with tampered `aud`, `iss`, `sub`, and role claims.
4. If Management API credentials found, enumerate minimal read scope before deeper tests.
5. Review Rules/Actions exports in IaC or admin backups for privilege injection.
6. Test org/tenant isolation in B2B setups — user A accessing org B resources.

## Validation

- Redirect issues require successful code/token delivery to attacker-controlled URI (or proof of open redirect chain).
- JWT issues require accepted token on protected API with modified claims.
- Management API findings need demonstrated action within granted scope (e.g., read user PII).

## Reporting

- Include tenant domain, client_id, API audience, and misconfigured field (callbacks, grants, scopes).
- Separate Auth0-side misconfig from application-side JWT validation failures.
- Recommend: PKCE-only public clients, no ROPG, strict callback lists, RBAC on Management API.

## Related Skills

- `oauth_oidc` — generic OAuth/OIDC attack patterns
- `authentication_jwt` — token tampering and algorithm confusion
- `saml` — enterprise SAML connections into Auth0
- `session_management` — refresh token and logout behavior
