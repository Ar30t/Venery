---
name: session-management
description: Session management testing for fixation, weak rotation, concurrent session abuse, logout semantics, and cookie attribute flaws
---

# Session Management

Session management flaws let attackers hijack, fixate, or reuse sessions across login, logout, and privilege changes. Test cookies, server-side session stores, JWT refresh flows, and device binding as one system. Pair with `authentication_jwt` for token-specific issues, `csrf` for cookie-driven state changes, and `race_conditions` for session-invalidation lag and concurrent-session races (a stolen session still valid right after password change/logout).

## Attack Surface

**Session carriers**
- HTTP cookies (`session`, `sid`, `connect.sid`, custom names)
- Bearer tokens in localStorage (different threat model — XSS)
- Refresh tokens, remember-me tokens, device tokens
- Mobile: opaque tokens in headers

**Lifecycle events**
- Login success, logout, password change, MFA enable/disable
- Role elevation, impersonation, account merge
- Idle timeout, absolute timeout, remember-me expiry

**Cookie attributes**
- `Secure`, `HttpOnly`, `SameSite`, `Path`, `Domain`, `__Host-`, `__Secure-` prefixes
- Partitioned cookies (CHIPS) on cross-site embeds

## High-Value Targets

- Login and SSO callback handlers that accept pre-set session IDs
- Logout that does not invalidate server-side session
- "Logout all devices" vs single-session logout
- Concurrent sessions: stolen session remains valid after password change
- Subdomain cookie scope (`Domain=.example.com`) enabling sibling takeover

## Reconnaissance

### Cookie inventory

After login, document all Set-Cookie headers:

| Cookie | HttpOnly | Secure | SameSite | Path | Domain | Notes |
|--------|----------|--------|----------|------|--------|-------|

Repeat after logout and after password change.

### Session ID entropy

- Length and charset of session identifier
- Whether ID appears in URL (session fixation risk)
- Whether new ID issued on login (rotation)

### Server-side behavior

- Does invalidating cookie server-side require hit to `/logout`?
- Multiple tabs: logout in one tab — others still active?
- API calls after logout with old cookie — still 200?

## Key Vulnerabilities

### Session fixation

1. Attacker obtains session ID (fixed URL, Set-Cookie before auth)
2. Victim logs in with that ID bound to attacker-known value
3. Attacker uses same ID as authenticated victim

Test: set cookie before login; verify new session issued post-auth.

### Insufficient rotation

- Login, password reset, MFA step-up should issue **new** session ID
- Old session should invalidate on password change (policy-dependent — document expected behavior)

### Concurrent / non-expiring sessions

- Stolen session usable after victim "logout" on one device
- No idle timeout on high-value apps
- Unlimited parallel sessions for credential stuffing persistence

### Logout flaws

- Logout is client-only (cookie deleted in JS, server still honors old ID)
- CSRF-able GET logout
- Logout skips refresh token revocation

### Cookie scope issues

- `Domain=.example.com` — poison sibling subdomain XSS steals cookie
- Missing `Secure` on HTTPS-only site
- `SameSite=None` without necessity — CSRF surface

### Session puzzling / swapping

- Mix mobile and web session formats
- Swap session between two user IDs via parameter tampering (rare, critical)

## Validation Criteria

Report when:

- Attacker can **use victim session** without stealing password (fixation, non-rotation, logout gap)
- **Old session works** after event that should invalidate (password change, logout)
- Cookie attributes enable **realistic theft** (missing HttpOnly + XSS elsewhere is chain, not standalone session bug)

## Tooling

- **proxy** — track Set-Cookie across flows
- **browser** — multi-tab logout tests
- **python** — replay cookie after logout/password API calls
- **terminal + curl** — scripted lifecycle matrix

## Reporting

- Session cookie name and attributes
- Lifecycle table: event → new SID? server invalidation?
- PoC steps with before/after cookie values (redact in customer report if needed)
- Remediation: rotate on login, server-side invalidate on logout, tight Domain/Path

## Methodology Summary

1. Map cookies and attributes at login
2. Test fixation and rotation on auth success
3. Test logout and password change invalidation
4. Test concurrent sessions and timeouts
5. Chain cookie scope issues with subdomain XSS or CSRF where applicable
