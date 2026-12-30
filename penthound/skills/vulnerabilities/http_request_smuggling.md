---
name: http-request-smuggling
description: HTTP request smuggling testing for desync between front-end and back-end parsers (CL.TE, TE.CL, TE.TE, HTTP/2 downgrade) leading to queue poisoning, auth bypass, and cache abuse
---

# HTTP Request Smuggling

Request smuggling exploits **disagreement on message boundaries** between two HTTP parsers in a chain (CDN → WAF → reverse proxy → app server). One component treats bytes as one request; the next treats leftover bytes as the start of the **next** request on the same connection. Impact includes stealing other users' requests/responses, bypassing front-end access controls, cache poisoning, and chained SSRF. Pair with `header_injection` for CRLF/framing primitives and `ssrf` when smuggling reaches internal routes.

## Attack Surface

**Architecture patterns**
- CDN (Cloudflare, Fastly, Akamai) → origin
- Ingress / API gateway → microservice
- WAF → load balancer → application server
- TLS terminator → HTTP/1.1 backend (HTTP/2 downgraded at edge)

**Parser pairs to suspect**
- Different servers for `Content-Length` vs `Transfer-Encoding: chunked`
- Lenient chunked parsers (ignore invalid chunk sizes, accept `0\r\n\r\n` early)
- Duplicate or conflicting length headers
- HTTP/2 `:method` / `:path` re-encoded to HTTP/1.1 with framing bugs

**Transports**
- HTTP/1.1 keep-alive (single TCP connection, queued requests)
- HTTP/2 to HTTP/1.1 conversion (H2.CL, H2.TE, H2.CR)
- WebSocket upgrade paths sharing connection pools (less common but worth noting)

## High-Value Targets

- Admin or internal-only routes blocked at edge but reachable on origin
- Auth headers stripped at CDN but honored by backend (`Authorization`, cookies)
- Session fixation / stealing victim `Cookie` or `Authorization` via response queue poisoning
- Cache keys that ignore smuggled inner request method/path
- Multi-tenant routing where Host or path is taken from smuggled inner request

## Reconnaissance

### Identify the chain

- Map `Via`, `Server`, `X-Cache`, `CF-RAY`, `X-Amz-Cf-Id`, custom gateway headers
- Note HTTP version on client vs what origin might see (H2 in browser, H1 to app)
- Test HTTP/1.1 explicitly with `curl --http1.1` even when browsers use H2

### Baseline framing behavior

- Send normal GET/POST; confirm keep-alive and pipelining support
- Observe 400/502 patterns for malformed `Transfer-Encoding`
- Probe duplicate `Content-Length` — some stacks reject, some pick first/last/sum

### Detection techniques (non-destructive first)

| Technique | Signal |
|-----------|--------|
| **CL.TE probe** | Front uses CL, back uses TE — timing difference vs clean request |
| **TE.CL probe** | Opposite order |
| **TE.TE obfuscation** | `Transfer-Encoding: chunked` with spaces, tabs, `xchunked`, duplicate TE headers |
| **Differential response** | Smuggled prefix causes 404/405 on next request vs expected 200 |
| **Timing** | Backend waits for chunk terminator while front already forwarded next request |

Use `proxy` history to compare raw requests and responses across attempts. Log exact byte sequences sent.

## Smuggling Variants

### CL.TE (Content-Length vs Transfer-Encoding)

Front-end honors `Content-Length`; back-end honors chunked body.

```http
POST / HTTP/1.1
Host: target.example
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```

Back-end reads chunked body (may treat `SMUGGLED` as start of next request); front-end forwards only 13 bytes.

### TE.CL

Front-end honors chunked; back-end uses `Content-Length` (less common today, still present).

```http
POST / HTTP/1.1
Host: target.example
Content-Length: 3
Transfer-Encoding: chunked

8
SMUGGLED
0


```

Tune chunk size and CL so front and back desync.

### TE.TE (obfuscated Transfer-Encoding)

Both support chunked but disagree on validity of obfuscated TE values:

- `Transfer-Encoding: chunked`
- `Transfer-Encoding : chunked`
- `Transfer-Encoding: xchunked`
- `Transfer-Encoding: chunked\r\nTransfer-Encoding: identity`
- Duplicate TE headers with different values

### HTTP/2 downgrade (H2.TE / H2.CL)

Browser or edge speaks H2; origin sees H1. Malformed `Content-Length` or `Transfer-Encoding` injected via H2 pseudo-headers or header splitting on downgrade. Test with tools that speak H2 and allow raw header control where possible; otherwise reproduce H1 smuggling against the origin port directly if exposed.

### Client-side desync (browser-powered)

Some apps reflect body into next request on same connection (browser keep-alive). Distinct from classic smuggling but similar impact — test with crafted forms and fetch from attacker pages when in scope.

## Exploitation Paths

### Queue poisoning (request hijacking)

1. Smuggle a partial request that prepends to the **next** request on the connection
2. Victim's real request becomes suffix of attacker-controlled method/path/headers
3. Capture reflected data in response (tokens, PII) or force victim into dangerous action

Confirm with two sequential requests on same connection: first smuggle prefix, second benign request — second response should reflect smuggled routing.

### Bypass front-end controls

- Edge blocks `GET /admin` but origin allows — smuggle inner `GET /admin HTTP/1.1` with Host/headers the backend trusts
- WAF inspects only first request line — inner smuggled request skips WAF rules

### Cache poisoning

- Smuggle request that causes cacheable response keyed on attacker-chosen path/header
- Requires understanding cache `Vary` and cache key (Host, URL, cookies)

### Chaining

- Smuggling → internal SSRF headers (`X-Original-URL`, `X-Rewrite-URL`) on backend
- Smuggling → host header override for virtual host routing

## Validation Criteria

A finding is **confirmed** only when you show:

1. **Parser desync** — reproducible boundary disagreement (not single 400/502 flake)
2. **Cross-request effect** — second request on same connection behaves differently because of first (status, body, reflected headers)
3. **Impact** — auth bypass, data from another context, cache poison, or access to blocked route — not merely "unusual response"

False positives:

- Normal pipelining without desync
- Load balancer closing connection (no keep-alive queue)
- WAF returning generic error that looks like desync

## Tooling (sandbox)

- **terminal + curl**: `curl --http1.1 -v --raw` style byte control; build requests in files and pipe with `nc` when needed
- **python**: construct raw sockets (`socket` / `httpx` with custom encoding) for exact CRLF and chunk boundaries
- **proxy**: capture raw streams; replay variants; compare timing
- Optional external scanners (if installed): `smuggler`, `h2csmuggler` — verify availability with `command -v` before relying on them

Always send `\r\n` line endings in raw smuggling payloads, not literal `\n` escapes in shell.

## Reporting

Document:

- Exact front-end and back-end products/versions if known
- Smuggling type (CL.TE, TE.CL, TE.TE, H2.*)
- Minimal raw request bytes (hex or escaped) for reproduction
- Two-request proof showing queue effect
- Impact: what an attacker gains on a shared connection (session theft, admin access, cache poison)

## Methodology Summary

1. **Map the chain** — CDN, WAF, LB, framework; HTTP versions at each hop
2. **Detect desync** — CL.TE / TE.CL / TE.TE probes; timing and differential responses
3. **Confirm keep-alive queue** — paired requests on one connection
4. **Exploit** — auth bypass, header steal, cache poison, internal route access
5. **Validate** — full two-connection or victim simulation; avoid reporting timing-only noise

Request smuggling is a **boundary-normalization** bug between HTTP parsers. Focus on the hop where framing rules diverge; one reproducible desync plus measurable cross-request impact is worth more than dozens of blind payloads.
