---
name: mobile_api
description: Mobile backend API security testing for authz/IDOR, token handling, certificate pinning bypass, and client-trust flaws
---

# Mobile API Security

Most of a mobile app's real risk lives in its backend API. Mobile clients are just one consumer; once traffic is intercepted, the API must defend itself. This skill focuses on testing the API behind mobile apps: authorization/IDOR, token and session handling, replay/signing weaknesses, and the false sense of security from client-side controls and pinning.

## Attack Surface

**Scope**
- REST/GraphQL/gRPC backends consumed by the app
- Auth/token endpoints (login, refresh, social/SSO, device registration)
- Request signing / HMAC / nonce schemes
- Push notification and device-binding endpoints

**Getting Visibility**
- Intercept with Burp/mitmproxy + user CA
- Bypass certificate pinning (objection/Frida) to read/modify traffic
- Capture the full API surface from the app's network calls

## Key Vulnerabilities

### Broken Authorization / IDOR

- Object IDs in requests not scoped to the authenticated user (load skill `idor`)
- Function-level authz gaps: admin/staff endpoints callable by normal users (load skill `broken_function_level_authorization`)
- Trusting client-supplied identifiers (`user_id`, `account_id`) over the token's subject
- Tenant isolation failures via headers/params

### Token & Session Handling

- Long-lived/non-expiring access tokens; refresh tokens never rotated/revocable
- JWT weaknesses: `alg=none`, weak secret, missing audience/issuer checks (load skill `authentication_jwt`)
- Tokens accepted after logout; no server-side revocation
- API keys/secrets hardcoded in the app used as the only auth

### Client-Trust & Replay

- Server trusts client-set fields it should derive (price, role, isPremium, balance)
- Request signing/HMAC keys embedded in the app (extractable) → forgeable signatures
- Missing nonce/timestamp → request replay
- Device-binding/attestation absent or bypassable (no Play Integrity / App Attest verification server-side)

### Mass Assignment & Input

- Update endpoints accepting privileged fields (load skill `mass_assignment`)
- Injection sinks reachable from API params (load skills `sql_injection`, `nosql_injection`, `command_injection`)
- File upload validation gaps (load skill `insecure_file_uploads`)

### Rate Limiting & Abuse

- OTP/login brute force without rate limits (load skill `api_rate_limit_bypass`)
- Enumeration via predictable IDs / verbose responses
- Business-logic abuse (coupons, referrals, transfers) (load skill `business_logic`)

### Information Disclosure

- Verbose errors, stack traces, debug endpoints
- Over-broad responses returning more fields than the client renders (relying on client to hide)
- Secrets/PII in responses or logs

## Testing Methodology

1. **Gain visibility** - Intercept traffic; bypass pinning to see/modify all API calls
2. **Map the API** - Enumerate endpoints, params, auth model, token types
3. **Authz matrix** - Test each endpoint as anonymous, user A, user B, and elevated roles
4. **IDOR sweep** - Swap object IDs and tenant identifiers across users
5. **Token tests** - Expiry, rotation, revocation on logout, JWT validation, replay
6. **Client trust** - Tamper price/role/flags the client sends; forge signatures with extracted keys
7. **Injection & mass assignment** - Push payloads into params and bodies
8. **Abuse controls** - Rate limits on OTP/login, enumeration, logic flaws

## Validation

1. For authz/IDOR, show cross-user/tenant access with role context documented
2. For tokens, demonstrate reuse after logout, missing rotation, or signature bypass
3. For client trust, show a tampered field changing server-side outcome (price/role)
4. Document endpoints, headers, tokens, and exact requests (with pinning-bypass note)

## False Positives

- Server re-deriving identity/price/role from the token and ignoring client values
- IDs that are unguessable AND still authorization-checked server-side
- Pinning bypass that only proves interception, not an actual server-side flaw
- Client-side validation backed by equivalent server-side enforcement
- Verbose responses containing only data the user is authorized to see

## Impact

- Cross-user/tenant data exposure and account takeover
- Privilege escalation via function-level authz gaps
- Financial/business-logic abuse through client-trust and replay
- Injection reaching backend stores and hosts

## Pro Tips

1. Pinning bypass is the entry ticket, not a finding — the real bugs are server-side authz
2. Never trust client-set identifiers, prices, or roles; verify the server re-derives them
3. Signing keys shipped in the app are extractable — treat client-side signatures as forgeable
4. Test token lifecycle hard: logout revocation, refresh rotation, audience/issuer checks
5. The same backend often serves web and mobile — compare authorization across clients
6. Over-fetching APIs that rely on the client to hide fields are a quiet data-leak source
7. Pair with `idor`, `authentication_jwt`, and `business_logic` for depth

## Summary

A mobile app's security is its API's security; client-side controls and pinning only slow an attacker who can already read the traffic. Enforce authorization, identity, and pricing server-side from trusted token data, manage token lifecycle rigorously, and assume every client-supplied value is attacker-controlled.
