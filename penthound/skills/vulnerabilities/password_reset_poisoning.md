---
name: password_reset_poisoning
description: Password reset poisoning testing via host header injection, token leakage, and reset flow logic flaws
---

# Password Reset Poisoning

Password reset poisoning manipulates how the application builds the reset link or handles the reset token so the secret link/token reaches the attacker instead of (or in addition to) the victim. The classic vector is host header injection into the email's link domain, but token handling and flow logic offer many variants.

## Attack Surface

**Scope**
- "Forgot password" / account recovery endpoints that email a reset link or OTP
- URL-generation code that derives the host from request headers
- Token issuance, storage, expiry, single-use, and invalidation logic

**Header Vectors**
- `Host`, `X-Forwarded-Host`, `X-Forwarded-Server`, `X-Host`, `X-Forwarded-For`
- Duplicate/ambiguous `Host` headers, absolute-URI request line, `Host: target` + `X-Forwarded-Host: attacker`

## Key Vulnerabilities

### Host Header Injection into Reset Link

- App builds `https://{Host}/reset?token=...` from the request Host/forwarded header
- Set `X-Forwarded-Host: attacker.com`; victim receives a link to attacker domain carrying the valid token
- Victim clicks → token sent to attacker; or attacker uses token directly

### Referer / DNS / Open Redirect Leakage

- Reset page loads attacker-controlled resources; token leaks via `Referer`
- Reset link passes through an open redirect that forwards the token to attacker
- Token in URL stored in logs, analytics, browser history, or shared caches

### Token Weaknesses

- Predictable tokens (sequential, timestamp-seeded, short, low entropy)
- Token not bound to the user (token for A works for B)
- No single-use enforcement; token valid after use or after password change
- Long/no expiry; token reusable indefinitely

### Flow Logic Flaws

- Reset response reflects the token or sets an authenticated session
- Email change not invalidating outstanding reset tokens
- "Reset" endpoint accepts a new password with only the email (no token) under some paths
- Account enumeration via differing responses for valid vs invalid emails (aids targeting)

### OTP Variants

- Recovery OTP brute-forceable (no rate limit/lockout)
- OTP reusable or shared across flows; race between request and verify

## Testing Methodology

1. **Trigger reset** - Submit a reset for a controlled victim account
2. **Header probes** - Inject `X-Forwarded-Host`/duplicate `Host`; inspect the received link domain
3. **Inspect token** - Entropy, length, predictability, binding to user, expiry, single-use
4. **Leakage paths** - Check Referer, redirects, logging, caching of the token
5. **Logic abuse** - Token reuse after use/after password change; tokenless reset paths
6. **OTP cases** - Brute force and reuse where OTP-based
7. **Chain to ATO** - Combine a leaked/forged token with the reset endpoint (load skill `account_takeover`)

## Validation

1. Show the reset email/link contains an attacker-controlled host or that the token is otherwise obtainable
2. Demonstrate resetting a victim (test) account's password using the captured/forged token
3. For token weaknesses, show predictability or cross-user validity reproducibly
4. Document headers, token, and the exact request sequence

## False Positives

- App uses a fixed, configured base URL (ignores request Host) for reset links
- Strong random tokens, single-use, short expiry, bound to the user
- `Host` validation/allowlist returning 400 for spoofed hosts
- Reset that requires the original email link AND fresh proof; no tokenless bypass
- Self-tests where you already control the victim mailbox legitimately

## Impact

- Account takeover via attacker-captured or forged reset tokens
- Mass exploitation if tokens are predictable or links are systematically poisoned
- Escalation to admin/staff accounts

## Pro Tips

1. `X-Forwarded-Host` is the highest-yield probe; many frameworks trust it for URL building
2. Always verify single-use and post-change invalidation of tokens
3. Tokens in URLs leak everywhere — check Referer, logs, and shared caches
4. Cross-user token validity is a severe, often-missed flaw
5. Chain open redirects on the reset page to exfiltrate tokens
6. Account enumeration on the reset endpoint makes targeting reliable; report it too
7. In white-box, find URL-building code that reads the Host header and recommend a configured base URL

## Summary

If reset links are built from request headers or tokens are weak, single-use is unenforced, or tokens leak, attackers redirect or replay the reset secret to seize accounts. Generate strong single-use tokens bound to the user, build links from a trusted configured base URL, and invalidate tokens on use and on any credential change.
