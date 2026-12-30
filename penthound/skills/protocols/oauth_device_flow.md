---
name: oauth_device_flow
description: OAuth 2.0 Device Authorization Grant testing for phishing, polling abuse, code entropy, and binding flaws
---

# OAuth Device Authorization Grant (Device Flow)

Security testing for the OAuth 2.0 Device Authorization Grant (RFC 8628), used by input-constrained devices (TVs, CLIs, IoT). The flow's split between the device and a separate browser creates distinct risks: device-code phishing, user-code brute force, polling abuse, and weak binding between the authorizing user and the requesting device. For general OAuth/OIDC depth, load skill `oauth_oidc`.

## Attack Surface

**Endpoints**
- Device authorization endpoint (`/device_authorization`) → returns `device_code`, `user_code`, `verification_uri`, `interval`, `expires_in`
- Token endpoint polled with `grant_type=urn:ietf:params:oauth:grant-type:device_code`
- Verification URI where the user enters the `user_code` and authenticates

**Flow Roles**
- Device (polls token endpoint) vs user's browser (approves) — bound only by the codes

## High-Value Targets

- The verification UI and user-code entry (phishing target)
- `user_code` entropy and rate limiting
- `device_code` confidentiality and binding
- Token issuance and scope/consent enforcement

## Key Vulnerabilities

### Device Code Phishing (primary risk)

- Attacker initiates the device flow, obtains a `user_code`/`verification_uri`, and tricks a victim into approving it (e.g., "enter this code to verify")
- Victim authenticates and approves → attacker's device receives tokens for the victim's account
- Aided by `verification_uri_complete` (QR/link prefilled with the code) — one click for the victim
- No phishing page needed; uses the legitimate IdP consent screen

### User-Code Brute Force

- Short/low-entropy `user_code` (e.g., 6-8 chars) without rate limiting → guess pending authorizations
- Predictable/sequential codes; reusable codes
- Brute force the verification endpoint to approve attacker codes via a victim's session, or hijack pending sessions

### Polling Abuse

- Ignoring the `interval` / `slow_down` → rapid token-endpoint polling (DoS, brute force amplification)
- No expiry enforcement on `device_code` (`expires_in` ignored)
- Device code reuse after token issuance

### Binding & Consent Flaws

- Weak binding between the approving user and the requesting device/client
- Consent screen not clearly showing the requesting client/scopes (user approves blindly)
- Missing or unclear device identification in the consent UI
- Cross-device consent not requiring fresh user authentication

### Token & Scope Issues

- Excessive scopes granted via device flow on shared/public devices
- Refresh tokens issued to constrained devices without revocation paths
- Tokens not bound to the device; replayable (load skill `authentication_jwt`)

## Testing Methodology

1. **Map the flow** - Trigger device authorization; capture codes, intervals, expiry, verification URI
2. **Phishing feasibility** - Assess how easily a victim could be tricked into approving an attacker-initiated code (esp. `verification_uri_complete`)
3. **User-code entropy** - Length, charset, predictability; attempt brute force against the verification endpoint (rate limits?)
4. **Polling controls** - Poll faster than `interval`; check `slow_down`, expiry, and code reuse
5. **Consent clarity** - Does the screen show client + scopes + device clearly and require auth?
6. **Binding** - Can a code approved by user A yield tokens to an unrelated device/client?
7. **Token/scope** - Scope minimization, refresh-token handling, revocation

## Validation

1. For phishing, demonstrate (with a consenting test victim) that approval delivers tokens to the attacker's polling device
2. For brute force, show user-code guessing succeeds without rate limiting
3. For polling, show interval/expiry/reuse controls missing
4. Document codes, endpoints, timings, and exact requests (test accounts only)

## False Positives

- High-entropy, rate-limited, single-use `user_code` with short expiry
- `slow_down`/`interval` enforced and `device_code` expiry honored
- Consent screen clearly identifying client, scopes, and device with fresh auth
- Strong binding so approval issues tokens only to the originating device/client
- Phishing-resistant UX (no `verification_uri_complete` for sensitive scopes, warnings)

## Impact

- Account takeover via device-code phishing (the dominant real-world abuse)
- Unauthorized token issuance through user-code brute force
- DoS / brute-force amplification via uncontrolled polling
- Over-privileged tokens on shared/public devices

## Pro Tips

1. Device-code phishing is the headline risk — it uses the real consent screen, so users trust it
2. `verification_uri_complete` (prefilled code/QR) makes phishing one click — scrutinize its use
3. Check `user_code` entropy AND rate limiting on the verification endpoint
4. Verify `interval`/`slow_down`/`expires_in` are enforced server-side, not just advisory
5. The consent UI must clearly name the client, scopes, and device and require fresh auth
6. Minimize scopes for device flow and ensure refresh tokens are revocable
7. Pair with `oauth_oidc`, `authentication_jwt`, and `account_takeover`

## Summary

The device flow trades a tight browser redirect for a loosely-coupled code exchange, opening the door to consent phishing, user-code brute force, and polling abuse. Use high-entropy rate-limited single-use codes, enforce intervals and expiry, make consent unambiguous with fresh authentication, and treat `verification_uri_complete` as a phishing accelerator.
