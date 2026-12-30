---
name: oauth-oidc
description: OAuth 2.0 and OpenID Connect security testing covering authorization code flow abuse, redirect_uri validation, PKCE, token leakage, and client mix-up
---

# OAuth / OIDC

OAuth 2.0 and OpenID Connect delegate authentication and authorization across clients, redirect URIs, and token endpoints. Failures often enable authorization code interception, token theft, client mix-up, and durable account takeover. Pair with `authentication_jwt` for JWT/JWKS issues, `open_redirect` for redirect allowlist bypasses, `csrf` for state-changing auth endpoints, `saml` for enterprise SAML SSO, and `auth0` for Auth0 tenant misconfigurations.

## Attack Surface

**Flows**
- Authorization code (with/without PKCE), implicit (legacy), hybrid, device code, client credentials, refresh token
- Resource owner password (deprecated but still deployed)
- Backchannel logout, front-channel logout, RP-initiated logout

**Actors**
- Public clients (SPA, mobile), confidential clients (web server, service)
- Multiple redirect URIs per client; dynamic client registration
- Federation: social login, enterprise IdP (Azure AD, Okta, Auth0, Cognito)

**Token Artifacts**
- Authorization `code`, `access_token`, `refresh_token`, `id_token`
- Opaque tokens vs JWT; token introspection/revocation endpoints

## High-Value Targets

- `/authorize`, `/token`, `/userinfo`, `/logout`, `/revoke`, `/introspect`
- Mobile deep links and custom URL schemes (`myapp://callback`)
- Account linking, connect/disconnect third-party providers
- Admin consent, tenant onboarding, impersonation/delegation
- Webhook or CLI clients with long-lived refresh tokens

## Reconnaissance

### Discovery

- Well-known: `/.well-known/openid-configuration`, `/oauth2/.well-known/openid-configuration`
- Document: `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `registration_endpoint`, supported `response_types`, `grant_types`, `code_challenge_methods_supported`
- Client IDs in HTML/JS bundles, mobile apps, GitHub OAuth app configs, public repos

### Client Profiling

- Public vs confidential: is `client_secret` required? exposed in frontend?
- Registered `redirect_uris`, `post_logout_redirect_uris`, `web_origins`
- Scopes requested vs enforced server-side
- PKCE required? `S256` only or `plain` accepted?

### Session and Cookies

- SSO cookies on IdP domain (Lax/None, cross-site authorize navigations)
- State/nonce cookies vs session storage
- SameSite impact on top-level redirects back to RP

## Key Vulnerabilities

### Redirect URI Validation

**Weak Allowlists**
- Prefix/suffix: `https://app.example` matches `https://app.example.evil.com`
- Subdomain wildcards: `*.example.com` matches `attacker.example.com.evil.net`
- Path-only registration with open redirect on trusted host: `/callback?next=//evil.com`
- `post_logout_redirect_uri` looser than login redirect

**Parser Differentials**
- Userinfo: `https://trusted@evil.com`, encoded `@`, backslash hosts
- Loopback variants: `http://127.0.0.1`, `http://[::1]`, custom schemes on mobile
- Fragment/query smuggling: registered path vs browser-resolved final URL

**Open Redirect Chaining**
- `redirect_uri=https://trusted.example/out?url=https://attacker.tld/cb`
- IdP returns code to trusted host; second hop delivers code to attacker

### Authorization Code Interception

- Missing or weak PKCE on public clients → steal code from referrer/logs/deep link
- Code reuse: single-use codes accepted multiple times
- Code sent in fragment (implicit/hybrid) visible to third-party scripts
- Leak via `Referer` when RP loads external assets after callback
- Mix-up: code issued for Client A redeemed at Client B's redirect/token endpoint

### State, Nonce, and CSRF

- Missing/predictable `state` → login CSRF, bind victim to attacker account
- Missing `nonce` in OIDC → ID token injection/replay in implicit/hybrid remnants
- `state` not bound to client/session; accepts empty or constant values
- Logout CSRF via GET-accessible logout without origin checks

### PKCE Downgrades

- Server accepts `plain` challenge or missing `code_verifier`
- `code_challenge_method` not enforced; swap S256 for plain
- Verifier length/charset not validated; brute-force short verifiers

### Client Authentication and Secrets

- `client_secret` in SPA/mobile bundle or public repo
- Token endpoint accepts missing/wrong secret for confidential clients
- Client impersonation via `client_id` alone on introspection/revocation
- Dynamic registration creates attacker-controlled redirect URIs

### Token Endpoint Issues

- Grant type confusion: refresh_token grant with stolen refresh; device code for wrong client
- Scope escalation on refresh: broader scopes returned than originally granted
- Refresh token rotation not enforced; old refresh works indefinitely
- Access token for one `audience` accepted by multiple resource servers

### OIDC-Specific

- ID token accepted as access token at APIs (`typ`/`aud` not checked)
- `acr`/`amr` claims trusted for step-up without re-authentication
- Userinfo endpoint returns PII without bearer validation
- Mix-up attack (RFC draft): redirect and client_id pairing errors across tabs

### Mobile and SPA

- Custom scheme hijack: another app registers same scheme
- App Links/Universal Links path overlap
- Implicit tokens in browser history; localStorage/sessionStorage exfiltration via XSS
- WebView OAuth without secure callback validation

### Logout and Session

- RP-initiated logout does not revoke tokens at IdP
- Front-channel logout iframes omit some sessions (partial logout)
- `id_token_hint` not validated; forced logout of wrong user

## Advanced Techniques

### Account Takeover Chains

1. Open redirect on `redirect_uri` → intercept code → exchange at `/token`
2. Login CSRF (no state) → victim session linked to attacker IdP account
3. XSS on RP → steal tokens from storage or fragment
4. Subdomain takeover on registered redirect host → receive codes

### Multi-Tenant and B2B

- Admin consent bypass: request excessive scopes on tenant install
- Cross-tenant token acceptance when `iss`/`tid` not validated
- Guest/anonymous flows issuing tokens with unexpected roles

### Device and Backchannel

- Device code phishing: attacker starts flow, victim approves
- Slow polling interval leaks approval timing
- CIBA/backchannel grants without binding to authenticated user session

## Chaining Attacks

- OAuth + open redirect: code/token delivery to attacker origin
- OAuth + CSRF: connect attacker's social account to victim profile
- OAuth + XSS: steal tokens from SPA storage or callback page
- OAuth + subdomain takeover: hijack whitelisted redirect host
- OAuth + SSRF: fetch internal token/metadata endpoints from server-side OAuth clients

## Testing Methodology

1. **Map providers and clients** - IdP metadata, all client_ids, redirect URIs, mobile schemes
2. **Capture baseline flow** - Authorize → callback → token → resource with two test users
3. **Mutate redirect_uri** - Exact, prefix, subdomain, path traversal, encoding, open redirect chain
4. **Exercise PKCE matrix** - With/without verifier, plain vs S256, method tampering
5. **Test state/nonce** - Omit, fix, replay across sessions and clients
6. **Token endpoint** - Grant types, client auth, scope refresh, rotation, revocation
7. **Cross-client tests** - Mix codes/tokens between clients and redirect URIs
8. **Logout and linking** - Disconnect, connect, logout CSRF, partial session end
9. **Compare transports** - Web, mobile deep link, WebView, backend-for-frontend

## Validation

1. Demonstrate code or token delivery to an attacker-controlled redirect endpoint (or equivalent mix-up)
2. Show missing or bypassed `state`/PKCE enabling session fixation or code redemption
3. Prove refresh reuse, scope escalation, or cross-client token/code acceptance
4. Provide reproducible authorize/token requests and responses (redact secrets in reports)
5. Confirm impact: account access, linking, or persistent token use post-logout

## False Positives

- Strict exact-match redirect URI registration with canonical URL parser
- PKCE S256 required for public clients; verifier validated
- One-time codes with rotation detection; confidential clients require secret
- State/nonce bound to session and rejected on mismatch
- ID tokens rejected by APIs; access tokens scoped per audience

## Impact

- Full account takeover via stolen codes/tokens or login CSRF
- Persistent API access via refresh tokens and weak revocation
- Cross-tenant or cross-client data access in B2B/SaaS
- Phishing and brand abuse on trusted IdP/RP domains

## Pro Tips

1. Test `post_logout_redirect_uri` and lesser-used flows before spending time on primary login
2. Compare server-side redirect validation to real browser navigation (parser differentials)
3. Hunt public `client_secret` and dynamic registration in repos and mobile binaries
4. For SPAs, check both hash and query callback handlers; fragments do not hit server logs but hit JS
5. Try cross-client redemption early when multiple OAuth clients exist
6. Device code and backchannel flows are high impact in enterprise tenants
7. Logout that leaves refresh tokens valid is a common finding — demonstrate refresh after logout

## Summary

OAuth/OIDC is secure only when redirect URIs, clients, codes, and tokens are bound together with one-time codes, PKCE for public clients, and strict state/nonce validation. Any looseness in redirect rules, client authentication, or token acceptance enables takeover.
