---
name: web_cache_deception
description: Web cache deception testing for tricking caches into storing private, authenticated responses at attacker-shareable URLs
---

# Web Cache Deception

Web cache deception (WCD) tricks a CDN/cache into storing a victim's private, authenticated response under a URL the attacker controls and can later fetch unauthenticated. It exploits the mismatch between how the origin routes a URL (ignoring a fake static suffix) and how the cache decides what is "cacheable" (often by extension/path). Distinct from cache poisoning, which corrupts the cached content for others.

## Attack Surface

**Scope**
- Sites behind a caching layer (Cloudflare, Akamai, Fastly, CloudFront, Varnish, nginx cache)
- Authenticated, per-user pages (account, profile, settings, dashboards, API responses)
- Endpoints that ignore trailing path segments or unknown extensions

**Preconditions**
- Origin returns sensitive content for an authenticated request to a "decorated" URL
- Cache stores the response based on a static-looking suffix or path rule
- Cache key omits authentication (cookies) for the decorated URL

## Key Vulnerabilities

### Static Extension Confusion

- `/account` returns private data; `/account/foo.css` still returns the account page at origin
- Cache sees `.css` and caches it publicly → attacker requests `/account/foo.css` later
- Test extensions caches treat as static: `.css .js .jpg .png .gif .ico .svg .woff .pdf .txt .html`

### Path Delimiter / Normalization Tricks

- Delimiters that origin and cache parse differently: `;`, `%2f`, `%00`, `%0a`, `?`, `#`, `!`
- `/account%00.css`, `/account;foo.css`, `/account/%2e%2e/foo.css`
- Encoded slashes and double-encoding to desync routing vs. cache rules

### Cacheability Override

- Origin sets `Cache-Control: private/no-store` but cache rules by extension override it
- Static-asset path rules (`/static/*`, `/*.js`) that overlap dynamic routes
- Caches honoring `Cache-Control` from origin but with path-based exceptions

### Header-Based Variants

- Caches that strip/ignore `Set-Cookie` and cache anyway
- Missing `Vary: Cookie/Authorization` so authenticated and anonymous share a cache entry

## Testing Methodology

1. **Find private pages** - Authenticated, user-specific responses worth stealing
2. **Decorate the URL** - Append `/<random>.css` (and other extensions) to a sensitive path
3. **Confirm origin behavior** - Authenticated request to decorated URL still returns private data
4. **Confirm caching** - Look for `cf-cache-status: HIT`, `x-cache: HIT`, `age:` header growth on repeat
5. **Cross-session fetch** - From a separate, unauthenticated client, request the same decorated URL
6. **Delimiter sweep** - Try `;`, `%00`, `%2f`, `%0a`, double-encoding to bypass cache key rules
7. **Verify leakage** - Confirm the second client receives the victim's private content

## Validation

1. Authenticate as victim, request the decorated URL, confirm private content returns
2. Show the response is cached (cache-status HIT / increasing Age)
3. From an unauthenticated/different session, fetch the same URL and retrieve the victim's data
4. Document the exact URL decoration, cache headers, and the leaked fields (redact real PII)

## False Positives

- Origin 404s or redirects on the decorated URL (no private content served)
- Responses marked `Cache-Control: private/no-store` that the cache actually respects (cache MISS always)
- Proper `Vary: Cookie` causing per-user cache keys (no cross-session leak)
- "HIT" on genuinely public content, not the authenticated page
- Self-observed leak using the same cookies (must prove cross-session)

## Impact

- Disclosure of other users' private/PII data via attacker-shareable URLs
- Session token / CSRF token theft if reflected in cached pages → account takeover
- Mass exposure when the cached URL is crawlable or shareable

## Pro Tips

1. Always confirm a real cross-session leak — self-observed caching is not a finding
2. Sweep many extensions; caches differ on which suffixes they treat as static
3. Delimiter desync (`;`, `%00`, encoded `/`) bypasses caches that match only literal `.ext`
4. Check `cf-cache-status`/`x-cache`/`age` to distinguish HIT vs MISS
5. Pages echoing CSRF/session tokens are highest impact — escalate to ATO
6. Distinguish from cache poisoning: WCD steals private content; poisoning serves attacker content to others
7. Re-test after the cache TTL to confirm persistence and shareability

## Summary

When the origin ignores a fake static suffix but the cache caches by that suffix, private authenticated pages get stored at attacker-fetchable URLs. Align cache rules with origin routing, key the cache on auth/cookies, and never cache responses lacking explicit public cacheability.
