---
name: websocket
description: WebSocket security testing covering origin validation, handshake vs message auth, subscription IDOR, and cross-site WebSocket hijacking
---

# WebSocket

WebSockets provide full-duplex channels over a single TCP connection, often sharing cookies and session state with the parent site. Security failures include missing Origin checks on upgrade, authentication only at handshake, IDOR on rooms/channels, and treating message payloads as trusted. Test parity with HTTP/REST authorization for the same operations.

## Attack Surface

**Handshake**
- `GET` upgrade with `Upgrade: websocket`, `Connection: Upgrade`
- `Sec-WebSocket-Key`, `Sec-WebSocket-Version`, `Sec-WebSocket-Protocol`
- Cookies and `Authorization` on upgrade (browser sends cookies cross-site unless blocked)
- `Origin` header — primary CSWSH defense in browsers

**Protocols**
- Raw JSON/text frames, Socket.io (Engine.IO), GraphQL subscriptions (graphql-ws, graphql-transport-ws)
- STOMP, MQTT over WebSocket, SignalR
- Binary protobuf/gRPC-Web frames

**Application Messages**
- Subscribe/unsubscribe, join room, RPC-style `type` + `payload`
- Heartbeat/ping, admin commands, chat, live trading, notifications
- File upload chunks, terminal streams, collaborative editing

## High-Value Targets

- `/ws`, `/socket`, `/socket.io/`, `/graphql` (WebSocket), `/signalr`
- Admin/monitoring streams, trading feeds, wallet balance updates
- Chat/support, impersonation/support “co-browse” channels
- CI/CD or infrastructure event buses exposed to browsers

## Reconnaissance

### Discovery

- JavaScript bundles: `new WebSocket`, `io(`, `createClient`, `graphql-ws`
- Network tab: upgrade requests, subprotocols, query tokens (`?token=`)
- Nmap/httpx may not show WS — use browser, `websocat`, or `curl` upgrade probes

### Handshake Inspection

```http
GET /ws HTTP/1.1
Host: api.target.example
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Version: 13
Origin: https://target.example
Cookie: session=...
```

Replay with `Origin: https://evil.example` and without cookies; note 101 vs 403 vs silent accept.

### Message Schema

- Capture frame types: `auth`, `subscribe`, `message`, `rpc`, GraphQL `subscribe` payloads
- Identify IDs: `roomId`, `userId`, `channel`, `tenantId`, `conversationId`
- Map which messages require prior `auth` frame vs implicit cookie auth

## Key Vulnerabilities

### Cross-Site WebSocket Hijacking (CSWSH)

Browsers send cookies on WebSocket handshake to target host. Without Origin validation, attacker page opens:

```javascript
const ws = new WebSocket('wss://api.target.example/ws');
ws.onopen = () => ws.send(JSON.stringify({ action: 'transfer', amount: 1000 }));
```

**Conditions**
- Session cookie without `SameSite=Strict` (or top-level navigation context)
- Server does not validate `Origin` / `Host` on upgrade
- No secondary secret in subprotocol or first message

### Weak Origin Checks

- Reflect allowed Origin substring
- Allow `null` Origin with credentials
- Check only Referer, not Origin
- Per-path inconsistency: strict on `/ws` but not `/socket.io/`

### Handshake-Only Authentication

- Cookie valid at upgrade; no per-message auth
- `auth` frame sent once; server never re-validates on privileged commands
- Token in query string (`wss://host/ws?token=`) logged by proxies and Referer

### Authorization and IDOR

- Join arbitrary `roomId` / `channel` / `userId` after connect
- Subscribe to other users' notification feeds by changing subscription id
- Admin broadcast channels reachable with user session
- GraphQL subscription on sensitive fields without resolver-level auth

### Injection and Logic

- SQL/NoSQL/command injection in message handlers treating payload as query
- XSS if server echoes client messages to other participants (stored DOM XSS)
- Rate limit absent on WS → brute force, spam, trading abuse
- Deserialization of binary/protobuf without schema validation

### Protocol-Specific

**Socket.io**
- Default path `/socket.io/`; namespace `/admin` without auth
- Polling transport CSRF-like vectors; CORS on polling + credentials

**GraphQL Subscriptions**
- Same IDOR as HTTP GraphQL; introspection over WS
- `connection_init` payload carrying weak API keys

**SignalR / STOMP**
- Destination headers trusting client-supplied `userId`
- Missing ACK/idempotency → duplicate financial operations

### Denial of Service

- Unbounded message size, subscription fan-out
- Compression extensions (CRIME-class concerns on secrets in body — context-dependent)

## Advanced Techniques

### Message Replay and Race

- Parallel frames: duplicate `place_order` before idempotency
- Replay captured frames after logout if server does not bind session to socket lifetime

### Token and Cookie Split

- HTTP API uses `Authorization` header; WS uses only cookie — test cross-auth confusion
- WS accepts long-lived query token while HTTP rotates session

### Infrastructure

- Reverse proxy WS routing to wrong backend (path-based)
- TLS termination strips client cert expected by upstream

## Chaining Attacks

- CSWSH + IDOR: cross-origin connect and subscribe to victim's channels
- CSWSH + business logic: race transfers via high-frequency frames
- XSS + WS: steal messages already visible in DOM vs direct WS exfil
- SSRF less common on WS; focus on cross-origin browser attacks and IDOR

## Testing Methodology

1. **Map endpoints and libraries** - Paths, subprotocols, Socket.io vs raw
2. **Origin matrix** - Legitimate, evil, null origins on upgrade; credentialed vs not
3. **Auth timing** - Handshake only vs per-message; logout then send frames
4. **IDOR on subscriptions** - Swap room/user/tenant IDs with two accounts
5. **Parity with HTTP** - Same operation via REST and WS; compare enforcement
6. **GraphQL** - Subscription queries for sensitive fields with another user's context
7. **Automate** - `websocat`, custom scripts, browser PoC for CSWSH
8. **Rate and size** - Flood controls, max payload (DoS — note if in scope)

## Validation

1. Demonstrate cross-origin (attacker Origin) authenticated socket or equivalent cookie-driven hijack
2. Show unauthorized subscription/read/write on another principal's channel or object id
3. Prove privileged action via WS denied on HTTP (or vice versa) — document inconsistency
4. Include capture of upgrade request and decisive message frames (redact secrets)
5. For GraphQL, show subscription data leak with foreign identifiers

## False Positives

- Origin allowlist enforced on upgrade with reject for attacker Origin
- Cookie `SameSite=Strict` and no sensitive actions over WS without in-band secret
- Per-message authorization matching HTTP for every action type
- Public read-only feeds intentionally anonymous

## Impact

- Real-time account takeover actions (trades, transfers, settings)
- Live PII/financial data exfiltration from notification streams
- Administrative control of broadcasts or support channels
- Fraud via message replay and race on trading WS APIs

## Pro Tips

1. Always replay upgrade with `Origin: https://evil.test` before deep message fuzzing
2. Compare Socket.io namespaces — `/admin` often less guarded than `/`
3. Test immediately after logout; sessions often persist on open sockets
4. GraphQL WS auth frequently weaker than HTTP — run same subscription IDOR tests
5. Query-string tokens in WS URL are high severity — leak via Referer and logs
6. Don't assume CSRF token protects WS — browsers don't send custom headers on handshake the same way
7. Build two-user captures and swap only subscription/channel identifiers

## Summary

WebSocket security requires strict Origin validation on upgrade, session binding for the socket lifetime, and per-message authorization equivalent to HTTP. Handshake-only auth and predictable channel IDs are the most common critical findings.
