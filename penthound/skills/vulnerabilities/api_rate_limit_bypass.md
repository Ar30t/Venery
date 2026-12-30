---
name: api-rate-limit-bypass
description: API rate limit and abuse control bypass testing via header rotation, key fragmentation, race conditions, and alternate endpoints
---

# API Rate Limit Bypass

Rate limits protect login, OTP, password reset, search, trading, and scraping endpoints. Bypass enables brute force, credential stuffing, enumeration, and business abuse. Pair with `business_logic`, `mfa_bypass`, `authentication_jwt`, and `idor`.

## Attack Surface

**Limit dimensions**
- Per IP, per account, per API key, per device fingerprint
- Sliding window vs fixed window vs token bucket
- Edge (CDN/WAF) vs application vs database layer (inconsistent = bypass)

**Protected operations**
- Login, register, password reset, MFA/OTP verify
- Coupon redeem, transfer, order placement, vote, comment
- Expensive queries: search, export, report generation

**Identifiers used for limiting**
- `X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP`
- User ID, email, phone, API key
- Route + method combination

## High-Value Targets

- `/login`, `/oauth/token`, `/otp/verify`, `/password/forgot`
- Trading: `/orders`, `/withdraw`, `/transfer`
- Admin: user search, bulk export
- GraphQL single endpoint (batching vs REST limits)

## Reconnaissance

### Baseline threshold

Send repeated identical requests until `429 Too Many Requests` or soft block (403, empty body, captcha):

- Record threshold count and window reset time
- Note response body leak ("try again in N seconds")

### Limit key discovery

Change one variable per series:

| Variant | Test |
|---------|------|
| IP | `X-Forwarded-For`, `X-Real-IP`, client IP rotation (if in scope) |
| Path | `/api/v1/login` vs `/api/v2/login`, trailing slash, case |
| Method | POST vs JSON PATCH same action |
| Auth | unauthenticated vs API key vs session |
| Body | same email different whitespace/case |

## Bypass Techniques

### Header spoofing

If app trusts client-supplied IP headers behind misconfigured proxy:

```http
POST /login HTTP/1.1
Host: target.example
X-Forwarded-For: 1.2.3.4
```

Rotate header per request to reset counter.

### Account / key rotation

- Credential stuffing with one attempt per account (under per-account limit) — logic abuse not infra bypass
- Pool of API keys if limits are per-key not per-tenant

### Race conditions

Parallel requests in same window before counter increments — common on OTP verify and coupon redeem (`race_conditions` skill).

### Alternate routes

- Legacy endpoint `/api/login` unlimited; new `/v2/auth/login` limited
- Mobile BFF vs public API different limits
- GraphQL mutations vs equivalent REST

### Parameter fragmentation

- JSON vs form, duplicate keys, array vs scalar same semantic
- GraphQL aliases batching multiple login attempts (if server counts as one)

### HTTP/2 or connection reuse

Some gateways limit per connection; new connections reset view — test ethically within scope.

## Validation Criteria

Report when:

- **Same abuse action** succeeds **beyond documented/policy limit** using a reproducible technique
- Compare control: limit works on default path, bypass works on variant
- Quantify: e.g. 1000 attempts where 10 allowed

Distinguish **intentional** per-account limits (attacker needs many accounts) from **infrastructure** bypass.

## False Positives

- CDN blocks attacker IP globally (WAF) mistaken for app rate limit
- Captcha introduced — document as control not bypass
- Limit only on wrong endpoint never used in production

## Tooling

- **python** — asyncio parallel requests with metrics
- **ffuf** — high-rate fuzz with custom headers (when appropriate)
- **proxy** — inspect 429 headers (`Retry-After`, `X-RateLimit-*`)
- **terminal + curl** — loops with header rotation

Stay within engagement rules; use proof-of-concept counts, not denial-of-service volumes.

## Reporting

- Endpoint and limit observed (N requests / window)
- Bypass technique and reproduction script outline
- Impact: credential brute, OTP guess, financial abuse, scraping
- Affected layer: edge vs app vs both

## Methodology Summary

1. Measure default limit and reset window
2. Fingerprint limit key (IP, user, route)
3. Test header/path/method alternates and races
4. Compare GraphQL/mobile/legacy routes
5. Report only with quantified exceedance and realistic abuse impact
