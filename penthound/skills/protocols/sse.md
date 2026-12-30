---
name: sse
description: Server-Sent Events security testing covering stream authentication, cross-user event leakage, reconnect token abuse, and injection into event payloads
---

# Server-Sent Events (SSE)

Security testing for `text/event-stream` endpoints. Focus on weak or missing authentication on long-lived connections, cross-user channel leakage, `Last-Event-ID` replay, and injection of attacker-controlled data into event payloads consumed by clients. Pair with `authentication_jwt`, `idor`, and `websocket` for real-time transport comparison.

## Attack Surface

**Endpoints**
- `GET /events`, `/stream`, `/notifications/stream`, `/api/live`, `/sse`
- `Content-Type: text/event-stream`
- `Cache-Control: no-cache`, `Connection: keep-alive`

**Authentication Patterns**
- Cookie session on EventSource (browser sends cookies automatically)
- Query token: `/stream?token=...` (leaks via Referer, logs, history)
- Initial HTTP auth then long-lived unauthenticated stream
- Separate auth on HTTP upgrade vs stream content

**Event Format**
```
event: message
id: 12345
data: {"type":"update","payload":{...}}

: comment heartbeat
```

**Client Usage**
- Native `EventSource` (no custom headers in classic API — forces query/cookie auth)
- Polyfills/fetch-based SSE with Authorization headers
- React/Vue hooks subscribing to user-specific channels

## High-Value Targets

### Missing or Weak Stream Auth

- Unauthenticated `/events` exposing global broadcasts including private data
- Predictable channel URLs: `/stream/user/{id}`, `/topics/account-{id}`
- Token in query string shared across users or logged server-side

### Cross-User Leakage

- Server fails to bind stream to authenticated user — subscribe to victim channel
- IDOR on channel parameter: change `userId`, `accountId`, `roomId`
- Shared Redis/pub-sub topic without per-subscriber ACL

### Last-Event-ID Replay

- Client reconnects with `Last-Event-ID` — server replays missed events
- Replay other users' events if ID is guessable or insufficiently scoped
- Historical events beyond authorized time window returned on reconnect

### Event Injection

- If server reflects user input into `data:` lines without sanitization:
  - JSON injection breaking client parsers
  - XSS when events rendered as HTML in dashboard
  - Fake `event:` types triggering client-side privileged actions
- CRLF injection in event fields if server concatenates untrusted input

### Resource Exhaustence

- Unbounded connections per user (slowloris-style stream hold)
- Missing heartbeat/timeout allowing dead connection accumulation
- Broadcast storms — admin events to all subscribers

## Reconnaissance

**Discover streams**
```bash
# Look for text/event-stream in responses
httpx -u https://target.tld -path /events,/stream,/api/notifications -include-response -mc 200

# JS bundle search
grep -r "EventSource\|text/event-stream" .
```

**Compare with WebSocket**
- Same app may secure WebSocket but leave SSE open (or vice versa)
- Load skill `websocket` for parallel testing

## Methodology

1. Identify all SSE endpoints from source, OpenAPI, and JS bundles.
2. Connect without auth, with user A token, attempt user B channel IDs.
3. Monitor event payloads for PII, tokens, internal IDs from other tenants.
4. Test reconnect with manipulated `Last-Event-ID` values.
5. If client renders events as HTML, inject payload in usernames/messages triggering SSE push.
6. Compare cookie vs header auth — EventSource header limitation often causes query-token anti-patterns.

## Validation

- Cross-user leakage requires foreign user data in event stream with evidence.
- Injection requires client-side impact (XSS, unauthorized UI action) or parser breakage with security effect.
- Auth bypass must show stream content intended for another principal.

## Reporting

- Include endpoint URL, auth mechanism, channel parameters, and sample event (redacted).
- Note browser EventSource constraints if query-token auth is root cause.
- Recommend: header-auth via fetch-stream polyfill, per-user channel ACLs, short-lived stream tokens.

## Related Skills

- `websocket` — alternative real-time transport
- `authentication_jwt` — token in query vs header
- `idor` — channel/user ID manipulation
- `xss` — client rendering of event data
- `csrf` — cookie-authenticated streams with sensitive actions triggered by events
