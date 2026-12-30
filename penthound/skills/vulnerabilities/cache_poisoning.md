---
name: cache-poisoning
description: Web cache poisoning and cache deception testing for unkeyed inputs, header normalization bugs, and cross-user response mix-ups at CDN and reverse proxies
---

# Cache Poisoning and Cache Deception

Web cache poisoning stores a malicious response in a shared cache (CDN, reverse proxy, browser cache) so **other users** receive attacker-controlled content. Cache deception tricks a cache into storing a **private** response under a **public** cache key. Related skills: `header_injection` (CRLF/unkeyed headers), `http_request_smuggling` (queue + cache), `cors_misconfiguration` (Origin in cache key).

## Attack Surface

**Cache layers**
- CDN: Cloudflare, FastAPI behind CloudFront, Akamai, Fastly
- Reverse proxy: nginx, Varnish, Envoy, API gateway
- Application micro-caches, SSR/ISR edge caches (Next.js, etc.)

**Cache key ingredients (typical)**
- Host, path, query string (sometimes selective)
- `Vary` headers: `Accept-Encoding`, `Accept`, `Origin`, `Cookie` (rare — dangerous if keyed on Cookie incorrectly)
- Normalized method (usually GET/HEAD only)

**Unkeyed inputs (high yield)**
- Headers: `X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`, custom `X-*`
- `Origin`, `Referer` when reflected but not in cache key
- Fat GET requests, unusual `Accept` values affecting response variant

## High-Value Targets

- JavaScript bundles and HTML shells (persistent XSS for all users)
- API JSON mistaken as cacheable (rare but critical)
- Password reset or OAuth pages reflected into `Location` or body
- Multi-tenant Host header routing at cache edge

## Reconnaissance

### Cache behavior

- Response headers: `Cache-Control`, `Age`, `X-Cache`, `CF-Cache-Status`, `Via`
- Send same URL twice; if second response has `Age > 0`, likely cached
- Parameter `cb=random` to bust browser cache while testing CDN

### Unkeyed header discovery

Use param-miner style probing (manual or tool if available):

1. Baseline GET request; note body hash/length
2. Add one header at a time with unique canary value
3. If response body changes but URL unchanged, header may be **unkeyed but reflected**
4. Test whether poisoned response persists for request **without** that header (second client simulation)

### Path normalization

- `/path` vs `/path/`, `/path/..`, `/path%2f`, case variants
- Cache deception: `/private/account` vs `/private/account.css` or `/private/account/nonexistent.js`

## Attack Patterns

### Unkeyed header poisoning

```http
GET /static/app.js HTTP/1.1
Host: target.example
X-Forwarded-Host: evil.example
```

If response body includes `https://evil.example/...` and caches, victims loading `/static/app.js` get attacker script URL.

### Web cache deception

Request path crafted so cache stores user-specific HTML as static asset:

```http
GET /account/settings/nonexistent.js HTTP/1.1
Host: target.example
Cookie: session=victim
```

If cache keys only on path suffix `.js` and ignores Cookie, public cache may serve victim's HTML to others.

### Fat GET / method confusion

Some caches cache GET bodies or unusual methods — test only when evidence supports it.

### Smuggling + cache

Smuggled inner request may poison cache for next user's connection — see `http_request_smuggling`.

## Validation Criteria

Confirmed when:

1. Attacker sends **one** poison request
2. **Separate** request (no poison header, different session or curl without cookies) receives poisoned content from cache (`Age` increment, matching malicious marker)
3. Impact is cross-user (not only self-poison)

Document cache TTL and purge behavior if known.

## False Positives

- User-specific cache only (private cache keyed on session)
- `Cache-Control: private, no-store` honored end-to-end
- Body change from error page, not stable poison payload

## Tooling

- **proxy** — compare two sessions, watch `Age` and body
- **terminal + curl** — header matrix scripts
- **python** — automate hash/compare loops
- **browser** — verify XSS execution from poisoned static JS URL

## Reporting

- Cache product/layer if identified
- Unkeyed input and reflected sink in response
- Two-request proof (poison → victim fetch)
- Severity: stored XSS via JS cache > open redirect in CSS > benign header echo

## Methodology Summary

1. Identify cacheable responses (`Age`, CDN headers)
2. Find unkeyed inputs that change response body
3. Craft poison payload suitable for mass delivery (script src, base tag, redirect)
4. Verify cross-user retrieval
5. Pair with smuggling or header injection when edge/backend disagree
