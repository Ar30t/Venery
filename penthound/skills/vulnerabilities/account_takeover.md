---
name: account_takeover
description: Account takeover chaining playbook covering auth flows, recovery, OAuth/SSO linking, and identity confusion
---

# Account Takeover (ATO)

Account takeover is the outcome of chaining weaknesses across authentication, recovery, identity binding, and session management. This playbook focuses on the end-to-end paths that lead to controlling another user's account, integrating findings from individual auth skills into a single attack narrative. Pair with `race_conditions` for reset-token/OTP double-consume and email/phone-change bind races.

## Attack Surface

**Scope**
- Login, registration, and credential management
- Password reset / account recovery
- Email/phone change and verification
- OAuth/SSO account linking and social login
- Session lifecycle and multi-device handling
- Support/admin impersonation features

**Cross-references**
- Load skill `authentication_jwt`, `oauth_oidc`, `mfa_bypass`, `session_management`, `password_reset_poisoning`, `idor` for deep technique detail

## Key Takeover Paths

### Recovery Flow Abuse

- Predictable/weak reset tokens (sequential, short, time-based, leaked in referrer)
- Reset token not invalidated after use or after email change
- Host header / password reset poisoning to redirect the reset link (load skill `password_reset_poisoning`)
- Reset response leaks token or sets a session for the target account
- OTP brute force on recovery codes (no rate limit / lockout)

### Email / Phone Change Hijack

- Change email without re-auth or without verifying the new address
- Race between "request change" and "verify" to bind attacker email to victim account
- Pre-account-creation: register the victim's email before they do; merge on later SSO

### OAuth / SSO Linking Confusion

- Account linking by email without verifying email ownership at the IdP
- "Login with Google" matching on unverified `email` claim → link to attacker IdP account
- `email` vs `sub` confusion: matching on mutable email rather than stable subject
- Missing `state`/PKCE enabling code/token injection (load skill `oauth_oidc`)

### Identity Confusion / IDOR

- User identifier in request body trusted over session (load skill `idor`)
- Mass assignment of `email`/`role`/`user_id` during profile update (load skill `mass_assignment`)
- Unicode/normalization collisions in usernames/emails (`admin` vs `аdmin`, case folding, `+` aliases, trailing dots)

### Credential & Session Attacks

- Credential stuffing where no MFA and weak rate limiting
- Session fixation: attacker-set session adopted post-login
- JWT weaknesses: `alg=none`, weak secret, `kid` injection (load skill `authentication_jwt`)
- Token leakage via referrer, logs, browser history, or shared caches (load skill `web_cache_deception`)

### MFA / 2FA Bypass

- Skipping the MFA step (direct navigation to post-login endpoint)
- Recovery code reuse / weak backup codes
- Race on enroll/verify; null/empty OTP acceptance (load skill `mfa_bypass`)

## Testing Methodology

1. **Map identity model** - How accounts are keyed (email/sub/username) and where input is trusted
2. **Recovery audit** - Token strength, invalidation, host-header influence, OTP rate limits
3. **Email/phone change** - Re-auth requirement, verification, race windows, pre-registration
4. **SSO linking** - Email verification at IdP, matching key, state/PKCE, multi-IdP collisions
5. **Identity confusion** - Body-vs-session identifiers, mass assignment, unicode collisions
6. **Session/JWT** - Fixation, rotation, token signing, leakage channels
7. **MFA** - Step-skip, brute force, recovery code reuse
8. **Chain** - Combine the weakest links into a full takeover narrative

## Validation

1. Demonstrate full control of a victim account you are authorized to target (test accounts)
2. Show the precise chain: each step's request/response and the trust violated
3. Prove persistence (changed credentials/sessions) or one-shot access depending on the path
4. Document minimal, reproducible steps; never target real third-party users

## False Positives

- Recovery requiring fresh re-authentication and invalidating tokens correctly
- SSO linking gated on IdP-verified email and stable `sub`
- Email change requiring confirmation at the new address before binding
- Rate limiting/lockout that actually blocks OTP and credential brute force
- "Takeover" only of self-owned test accounts due to shared cookies (not cross-user)

## Impact

- Full compromise of victim accounts and their data/funds/privileges
- Pivot to admin/staff accounts and tenant-wide compromise
- Reputational and regulatory consequences from PII exposure

## Pro Tips

1. Think in chains: one medium finding (host-header) plus another (token reuse) equals full ATO
2. SSO email-matching without IdP verification is a recurring high-impact bug
3. Always test the email/phone change flow for missing re-auth and race conditions
4. Unicode/normalization collisions silently merge distinct identities
5. Verify reset tokens die after use AND after password/email change
6. Direct-navigate past MFA to test step enforcement, not just the happy path
7. Capture the whole sequence; ATO reports are judged on the demonstrable chain

## Summary

Account takeover rarely comes from one bug; it emerges where authentication, recovery, identity binding, and sessions disagree about who the user is. Bind accounts to verified, stable identifiers, require re-authentication for sensitive changes, and invalidate tokens and sessions on every credential or identity transition.
