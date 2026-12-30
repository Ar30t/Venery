---
name: keycloak
description: Keycloak / OIDC IdP security testing for realm misconfig, client flaws, token validation, and admin exposure
---

# Keycloak

Security testing for Keycloak (and similar OIDC/SAML identity providers like Red Hat SSO). As the IdP, Keycloak is a critical trust anchor: realm and client misconfigurations, weak token validation, exposed admin endpoints, and flow gaps enable account takeover across every connected application. For protocol-level OAuth/OIDC technique depth, load skill `oauth_oidc`.

## Attack Surface

**Endpoints**
- Well-known: `/realms/{realm}/.well-known/openid-configuration`
- Auth/token: `/realms/{realm}/protocol/openid-connect/auth`, `/token`, `/userinfo`, `/logout`, `/certs`
- Admin: `/admin/`, Admin REST API `/admin/realms/...`
- Account console: `/realms/{realm}/account`

**Config**
- Realms, clients (public vs confidential), redirect URIs, scopes, roles, client policies
- Token settings, signature algorithms, client authenticators

## High-Value Targets

- Master realm admin console / default `admin` credentials
- Clients with wildcard/loose redirect URIs
- Public clients performing sensitive flows; implicit flow enabled
- Token signature/validation gaps at resource servers
- Exposed Admin REST API

## Reconnaissance

```
GET /realms/{realm}/.well-known/openid-configuration
GET /realms/{realm}/protocol/openid-connect/certs       # JWKS
GET /admin/                                              # admin console
GET /realms/master/.well-known/openid-configuration     # master realm
GET /realms/{realm}/account
```
- Enumerate realms (common names, error differences), client IDs from app traffic
- Version disclosure via console assets / headers (map to CVEs)
- Source-aware: client configs, `redirectUris`, adapter settings

## Key Vulnerabilities

### Admin & Default Credentials

- Default `admin/admin` (master realm) or weak admin creds
- Admin console / Admin REST API exposed to the internet
- Master realm admin can compromise all realms

### Client Misconfiguration

- Wildcard / overly broad `redirectUris` (`https://app/*`, `*`) → code/token theft (load skill `open_redirect`)
- Public clients without PKCE for authorization-code flow
- Confidential client secrets leaked (client bundles, repos)
- Implicit flow enabled (token in URL fragment, leakable)
- Permissive web origins / CORS

### Token Validation Flaws (at resource servers)

- Resource servers not validating `iss`, `aud`, `azp`, signature, expiry
- Accepting tokens from the wrong realm/client (audience confusion)
- `alg` confusion / weak keys (load skill `authentication_jwt`)
- Not honoring token revocation / long-lived tokens

### Flow & Feature Abuse

- Open registration enabling self-service account creation in sensitive realms
- Account linking by unverified email → ATO (load skill `account_takeover`)
- Brute force on token/login endpoints without lockout (load skill `api_rate_limit_bypass`)
- Password reset / required-actions flow weaknesses
- Offline tokens / refresh tokens with excessive lifetime

### Known CVEs

- Historic SSRF (admin endpoints/identity broker), open redirect, XSS in console, path traversal — fingerprint version and check
- Identity broker / token exchange misconfig enabling privilege escalation

## Testing Methodology

1. **Discover** - Pull well-known config, JWKS; enumerate realms and clients
2. **Admin exposure** - Probe `/admin/`, master realm, default creds, Admin REST API reachability
3. **Client audit** - Redirect URI strictness, PKCE, flow types, web origins, secret exposure
4. **Token validation** - Test resource servers for iss/aud/sig/exp enforcement and cross-realm acceptance
5. **Flows** - Registration, account linking, reset, brute force, token lifetimes
6. **Version CVEs** - Map version to known SSRF/redirect/XSS issues
7. **Authz** - Role/scope mapping, fine-grained admin permissions

## Validation

1. For redirect/client issues, demonstrate code/token delivery to an attacker-controlled URI
2. For token flaws, show a resource server accepting an improper token (wrong aud/realm/sig)
3. For admin exposure, show console/API reachable (and default creds if applicable)
4. Document realm, client, endpoints, and exact requests/tokens (redacted)

## False Positives

- Strict exact-match redirect URIs and PKCE-enforced public clients
- Resource servers validating iss/aud/signature/expiry correctly
- Admin console restricted to internal networks / strong creds
- Implicit flow disabled; short token lifetimes with revocation
- Realm enumeration returning uniform responses (no oracle)

## Impact

- Cross-application account takeover (IdP compromises every relying app)
- Token theft via loose redirects/implicit flow
- Full realm/tenant compromise via admin exposure
- Privilege escalation through scope/role/token-exchange misconfig

## Pro Tips

1. The master realm admin is game over — always test its exposure and default creds
2. Wildcard redirect URIs are the highest-yield client bug → code/token exfiltration
3. The IdP can be perfect while resource servers fail to validate aud/iss/signature — test both sides
4. Fingerprint the version; Keycloak has notable SSRF/redirect/XSS CVEs
5. Audience confusion (token for client A accepted by client B) is common and impactful
6. Check PKCE on public clients and that implicit flow is disabled
7. Pair with `oauth_oidc`, `authentication_jwt`, and `account_takeover`

## Summary

Keycloak is a central trust anchor, so a single realm, client, or token-validation misconfiguration cascades into cross-app account takeover. Lock down the admin/master realm, enforce strict redirect URIs and PKCE, validate `iss`/`aud`/signature at every resource server, and keep the IdP patched.
