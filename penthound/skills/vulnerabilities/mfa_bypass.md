---
name: mfa-bypass
description: Multi-factor authentication bypass testing for OTP race conditions, backup codes, step-up gaps, MFA fatigue, and recovery flow abuse
---

# MFA Bypass

Multi-factor authentication adds a second factor after primary auth. Failures appear when the second step is optional, reusable, raceable, or bypassed via recovery/API paths. Pair with `authentication_jwt`, `oauth_oidc`, `session_management`, `business_logic`, and `race_conditions` (parallel OTP/MFA verify races on the same valid window).

## Attack Surface

**MFA types**
- TOTP (authenticator apps), SMS/email OTP, push approve, WebAuthn/FIDO2
- Backup/recovery codes, "trusted device" cookies
- Step-up MFA for sensitive actions only (not at login)

**Bypass surfaces**
- Login API that accepts password-only after partial MFA state
- MFA enrollment/disable without re-auth
- Recovery flows: email reset skips MFA
- Alternate login: magic link, social login without MFA inheritance
- Internal/admin/support tools resetting MFA

## High-Value Targets

- `/login/verify`, `/mfa/challenge`, `/otp/validate`
- `/mfa/enable`, `/mfa/disable`, backup code generation
- Wire transfer, password change, API key create — step-up prompts
- Mobile API endpoints missing MFA enforced on web

## Reconnaissance

### MFA flow map

Document ordered steps:

1. Primary credential → session or `mfa_pending` token
2. Factor verification → full session
3. Which endpoints work with **partial** auth state?

Capture tokens between steps: cookie names, JWT claims (`amr`, `acr`, `mfa_pending`).

### Rate limits and lockout

- OTP attempt limits per user/IP/device
- Lockout duration and reset via password reset
- Push notification retry behavior

## Key Vulnerabilities

### OTP brute force and race

- 6-digit TOTP/SMS: test lockout before claiming bypass
- **Parallel requests** with same valid window (race on verify endpoint)
- OTP accepted multiple times (replay) or not invalidated after use

### Backup codes

- One-time use enforced?
- Codes leaked in email/logs; predictable format
- Regenerate unlimited backup codes without MFA

### MFA disable / swap without step-up

```http
POST /api/mfa/disable HTTP/1.1
Cookie: session=...
```

If 200 with password-only session, MFA removed.

### Step-up bypass

Sensitive action should require fresh MFA; test direct API with session that only passed login MFA once (or never for that action class).

### MFA fatigue (push)

Repeated push prompts until user approves — document as user-risk finding when push has no number matching or geo context.

### Recovery path downgrade

- Password reset email link grants full session without MFA
- OAuth login bypasses MFA configured on local account

### JWT / claim trust

- `mfa: true` claim set client-side or by weak internal API
- Downgrade `acr` from `mfa` to `pwd` still accepted

## Validation Criteria

Confirmed bypass requires:

- Access to **protected resource or action** without possessing second factor
- Or **persistent** MFA disablement without proper re-authentication
- Document lockout policy when testing OTP brute — stay within scope rules

Not sufficient alone: missing rate limit without demonstrated code guess or race win.

## Tooling

- **python** — parallel OTP verify requests (respect rate limits in report)
- **proxy** — replay and reorder MFA steps
- **browser** — full login UX including push
- **terminal + curl** — API-only MFA path testing

## Reporting

- Full auth flow diagram (before/after)
- Exact endpoint and parameter bypassed
- Whether bypass is account-wide or single action
- Recommendations: bind MFA to step-up, invalidate pending states, secure recovery parity

## Methodology Summary

1. Map primary auth → MFA → session states
2. Test partial-state API access
3. Test OTP replay, race, and lockout
4. Test MFA enroll/disable/recovery paths
5. Compare web vs mobile vs API enforcement
