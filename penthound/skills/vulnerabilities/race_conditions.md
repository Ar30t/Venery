---
name: race-conditions
description: Race condition and TOCTOU testing — authz/authn check-then-use bypass, double-spend, one-time-token reuse, and concurrent state manipulation, with pre-imported concurrency primitives (race_burst/race_lastbyte) and verifier-provable race_divergence PoCs
---

# Race Conditions

Concurrency bugs enable duplicate state changes, quota bypass, financial abuse, and — most damaging — **authorization and authentication bypass**. Any decision made at *time-of-check* can be invalid at *time-of-use* (TOCTOU) if state changes in between, or if a "one-time" check is evaluated by many requests before its side effect commits. Treat every read–modify–write, every auth-gated action, and every multi-step workflow as adversarially concurrent. Pair with `idor`, `broken_function_level_authorization`, `mfa_bypass`, `session_management`, `account_takeover`, `authentication_jwt`, `business_logic`, and `fintech_logic`.

## Attack Surface

**Read-Modify-Write**
- Sequences without atomicity or proper locking

**Check-Then-Use (TOCTOU)**
- An authz/authn decision, balance check, or state check made at T1 and acted on at T2 without re-validation or atomic consume

**Multi-Step Operations**
- Check → reserve → commit with gaps between phases

**Cross-Service Workflows**
- Sagas, async jobs with eventual consistency

**Rate Limits and Quotas**
- Controls implemented at the edge only

## High-Value Targets

- Auth/authz flows: password reset/OTP consumption, MFA verify, session minting, session/permission revocation, refresh-token rotation, device trust
- Payments: auth/capture/refund/void; credits/loyalty points; gift cards
- Coupons/discounts: single-use codes, stacking checks, per-user limits
- Quotas/limits: API usage, inventory reservations, seat counts, vote limits
- File/object storage: multi-part finalize, version writes, share-link generation
- Background jobs: export/import create/finalize endpoints; job cancellation/approve
- GraphQL mutations and batch operations; WebSocket actions

## AuthN/AuthZ TOCTOU

Authorization races are the highest-impact class because they defeat access control itself, not just quotas. The bug is a **check → use** separation: the server authorizes the request against a state that is (a) mutated concurrently, or (b) supposed to be single-use but is read by many requests before the "consumed" write lands.

### Patterns

- **One-time credential double-consume** — an OTP, MFA code, password-reset token, magic link, or email-verification token is validated by N concurrent requests *before* the "mark consumed" write commits → multiple valid sessions or multiple state changes from a single credential.
- **Permission-revocation lag** — an action authorized against a role/permission that is being revoked concurrently (role downgrade, ban, logout, session kill, API-key rotation); the in-flight request rides the stale grant. Includes *"a stolen session still works in the moment right after a password change or logout."*
- **Entitlement / seat / license double-use** — `check seats_remaining > 0 → assign` run concurrently to exceed the cap, or reuse a strictly single-use entitlement.
- **Approval / state-machine race** — an object must be in state `pending` to be acted on; concurrently `approve` + `act` so both the state check and the privileged action pass.
- **Ownership / scope re-check gap (Race + IDOR)** — ownership validated at T1, then the referenced ID or the resource's ownership is mutated at T2 (swap the ID, transfer ownership) before use.
- **Just-in-time / step-up window** — elevated privilege granted for a short window; fire the privileged action concurrently with the grant, or just as it is supposed to expire.
- **Token rotation race** — refresh-token rotation or JWKS key rollover where both old and new are briefly accepted (see `authentication_jwt`).

### How to test

1. Enumerate every auth-gated, state-changing action (lean on `broken_function_level_authorization` and `idor`). Record them with **`record_race_triage`** (rank each candidate by value — OTP/reset/MFA/revocation/token-rotation are `high`); it computes your coverage (probed/enumerated) and tells you which high-value endpoints you have not probed yet, so you test those first and don't miss the highest-impact ones.
2. For each, locate the **check → consume/commit** separation.
3. Baseline: one legitimate request → expect exactly one success or a correct denial.
4. Attack: fire N concurrent identical requests (see Exploitation below). For revocation races, interleave the privileged action with the revoking action instead of sending identical copies.
5. Prove the *authorization invariant* broke — not just that two requests ran: two valid sessions from one OTP, action succeeded after revocation, seat cap exceeded, another user's object mutated, `pending`-only action run twice.

> Coverage: call `record_race_triage` early (right after enumeration) and again after probing to update coverage. Prioritize probing every `high`-priority endpoint before lower-value ones — the tool's `unprobed_high_priority` list is your worklist.

## Reconnaissance

### Identify Race Windows

- Look for explicit sequences: "check balance then deduct", "verify coupon then apply", "check permission then perform action", "check inventory then purchase"
- Watch for optimistic concurrency markers: ETag/If-Match, version fields, updatedAt checks
- Examine idempotency-key support: scope (path vs principal), TTL, and persistence (cache vs DB)
- In white-box mode, grep for the *temporal gap*: an authz/ownership/validity check followed later by a state mutation or resource use with no re-check, no lock, and no transaction wrapping both (e.g. `if can_update(user, obj): ... obj.state = X` split across calls). Flag missing DB row locks, `SELECT ... FOR UPDATE`, upserts, or atomic compare-and-set around auth+mutation.
- Map cross-service steps: when is state written vs published, what retries/compensations exist

### Signals

- Sequential request fails/denied but parallel succeeds
- Duplicate rows, negative counters, over-issuance, or inconsistent aggregates
- Two 2xx (or two valid tokens/sessions) for an intent that should yield exactly one
- Distinct response shapes/timings for simultaneous vs sequential requests
- Audit logs out of order; multiple 2xx for the same intent; missing or duplicate correlation IDs

## Key Vulnerabilities

### Request Synchronization

- HTTP/2 single-packet attack: multiplex ~20–30 requests into one TCP packet to erase network jitter (the reliable primitive for tight windows)
- HTTP/1.1 last-byte synchronization: open N connections, send all but the final byte, then release the final byte on all connections simultaneously
- Connection warming: pre-establish sessions, cookies, and TLS to remove jitter

### Idempotency and Dedup Bypass

- Reuse the same idempotency key across different principals/paths if scope is inadequate
- Hit the endpoint before the idempotency store is written (cache-before-commit windows)
- App-level dedup drops only the response while side effects (emails/credits) still occur

### Atomicity Gaps

- Lost update: read-modify-write increments without atomic DB statements
- Partial two-phase workflows: success committed before validation completes
- Unique checks done outside a unique index/upsert: create duplicates under load

### Cross-Service Races

- Saga/compensation timing gaps: execute compensation without preventing the original success path
- Eventual consistency windows: act in Service B before Service A's write is visible
- Retry storms: duplicate side effects due to at-least-once delivery without idempotent consumers

### Rate Limits and Quotas

- Per-IP or per-connection enforcement: bypass with multiple IPs/sessions
- Counter updates not atomic or sharded inconsistently; send bursts before counters propagate

### Optimistic Concurrency Evasion

- Omit If-Match/ETag where optional; supply stale versions if server ignores them
- Version fields accepted but not validated across all code paths (e.g., GraphQL vs REST)

### Database Isolation

- Exploit READ COMMITTED/REPEATABLE READ anomalies: phantoms, non-serializable sequences
- Upsert races: use unique indexes with proper ON CONFLICT/UPSERT or exploit naive existence checks
- Lock granularity issues: row vs table; application locks held only in-process

### Distributed Locks

- Redis locks without NX/EX or fencing tokens allow multiple winners
- Locks stored in memory on a single node; bypass by hitting other nodes/regions

## Exploitation & Concurrency Tooling

Two concurrency primitives are **pre-imported into every `python_action` session** — use them instead of hand-rolling barriers and sockets. Pick by how tight the window is; escalate only if the wide-window burst fails. Both return a summary dict `{"successes": int, "statuses": {code: count}, "max_spread_ms": float, "race_fired": bool, ...}` — `successes > 1` (i.e. `race_fired`) means the race broke the invariant, and `max_spread_ms` is your synchronization jitter (lower is tighter).

Note on timing: inside the sandbox, `requests`/`httpx` route through the system HTTP(S) proxy (Caido), which adds a hop and jitter — fine for wide windows (`race_burst`). For tight windows, **raw sockets connect directly and ignore the proxy** (`race_lastbyte`), giving far better synchronization.

### 1. `race_burst` — threaded burst (wide windows, simplest)

```python
# python_action session — race_burst is already in scope (no import needed).
r = race_burst(
    "POST", "https://target.example/api/redeem",
    headers={"Authorization": "Bearer <token>", "Content-Type": "application/json"},
    body='{"code":"ONE-TIME-CODE"}', n=20,
)
print("STATUSES", r["statuses"], "spread_ms", r["max_spread_ms"])
print(f"attack_success={r['successes']}")     # >1 => race (r["race_fired"] is True)
```

### 2. `race_lastbyte` — last-byte synchronization (tight windows, reliable)

```python
# Raw sockets, direct to target (bypasses proxy). Sends all but the last byte,
# then releases the final byte on every connection simultaneously.
r = race_lastbyte(
    "/api/redeem", "target.example", port=443, method="POST",
    headers={"Authorization": "Bearer <token>", "Content-Type": "application/json"},
    body='{"code":"ONE-TIME-CODE"}', n=20, tls=True,   # tls=False for a plaintext lab
)
print("STATUSES", r["statuses"], "spread_ms", r["max_spread_ms"])
print(f"attack_success={r['successes']}")
```

For HTTP/2 targets, the single-packet attack is stronger still — `httpx`/`aiohttp` with `http2=True` over one warmed connection lands multiplexed requests with sub-millisecond spread. Prefer `race_lastbyte` as the default when hand-rolling h2 is impractical.

### 3. Parallel shells (quick, language-free)

```bash
# terminal_execute — 30 requests in parallel via xargs -P
seq 30 | xargs -P 30 -I{} curl -s -o /dev/null -w "%{http_code}\n" \
  -X POST https://target.example/api/redeem \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"code":"ONE-TIME-CODE"}' | sort | uniq -c
```

## Proving a Race (write a PoC the verifier accepts)

Reports are verified by re-running `poc_script_code` in the sandbox and evaluating your declared `success_criterion` against captured output — the script's exit code is *not* the oracle. A race is probabilistic, so **do not hand-roll a loop-until-win inside the script**. Two platform features make a race provable in one report:

**1. The oracle owns the retry — declare `<repeat>`.** Add `<repeat>N</repeat>` (max 10) to the criterion and the platform re-runs your `poc_script_code` up to N times, proving on the first run whose criterion fires (the evidence records `attempts_run`/`hits`; add `<min_hits>K</min_hits>` to require K wins). So each PoC run should be a **single fast burst** that prints its result and exits — not a 90s internal loop. This beats timing jitter far more reliably than an in-script loop and keeps every run well under `PENTHOUND_POC_VERIFY_TIMEOUT` (default 120s).

**2. Prove divergence, not a marker — use `race_divergence`.** Print the concurrent burst's success count as `attack_success=N` and the sequential baseline's as `control_success=M`. The oracle proves the race only when `attack_success >= 2` AND `control_success <= 1` (thresholds overridable via `<min_attack_successes>`/`<max_control_successes>`) — i.e. the concurrent path genuinely *over-succeeds* where sequential does not. An unconditional marker cannot fake this, so it is far harder to false-positive than `output_contains`. Supply the baseline either inline (one PoC prints both counts) or as `control_script_code` (the same action sent sequentially, printing `control_success=`).

Structure:

1. **One burst round** of N concurrent identical requests (see Exploitation). Count the successes.
2. **Print the labeled count** on stdout: `attack_success=<count>` (the oracle reads stdout, not stderr).
3. **Exit** — do not loop internally; declare `<repeat>` so the oracle re-fires the burst.
4. **Declare `race_divergence`** with `control_script_code` for the sequential baseline (or print `control_success=` inline).

```python
# poc_script_code — ONE concurrent burst via the pre-imported helper; the oracle re-runs it.
r = race_burst(
    "POST", "https://target.example/api/redeem",
    headers={"Authorization": "Bearer <token>", "Content-Type": "application/json"},
    body='{"code":"ONE-TIME-CODE"}', n=20,
)
print(f"attack_success={r['successes']}")     # >1 success => the race fired this round
```

```python
# control_script_code — the SAME action sent SEQUENTIALLY: exactly one should succeed.
import requests
URL = "https://target.example/api/redeem"
HEADERS = {"Authorization": "Bearer <token>", "Content-Type": "application/json"}
BODY = '{"code":"ONE-TIME-CODE"}'
ok = 0
for _ in range(20):
    r = requests.post(URL, headers=HEADERS, data=BODY, timeout=15)
    if r.status_code in (200, 201): ok += 1
print(f"control_success={ok}")
```

```xml
<type>race_divergence</type>
<repeat>8</repeat>
<description>Concurrent burst yields >1 success (attack_success) while the sequential control yields <=1 (control_success), proving the check-then-consume is not atomic. Retried up to 8 times to beat timing jitter.</description>
```

For auth races where each round *consumes* the credential (OTP, reset token), mint a **fresh credential at the top of the PoC** (and of the control) so every verification run tests an unspent code — the `<repeat>` re-runs the whole script, so the minting re-runs with it.

## Bypass Techniques

- Distribute across IPs, sessions, and user accounts to evade per-entity throttles
- Switch methods/content-types/endpoints that trigger the same state change via different code paths
- Intentionally trigger timeouts to provoke retries that cause duplicate side effects
- Degrade the target (large payloads, slow endpoints) to widen race windows

## Special Contexts

### GraphQL

- Parallel mutations and batched operations may bypass per-mutation guards
- Ensure resolver-level idempotency and atomicity
- Persisted queries and aliases can hide multiple state changes in one request

### WebSocket

- Per-message authorization and idempotency must hold
- Concurrent emits can create duplicates if only the handshake is checked

### Files and Storage

- Parallel finalize/complete on multi-part uploads can create duplicate or corrupted objects
- Re-use pre-signed URLs concurrently

### Auth Flows

- Concurrent consumption of one-time tokens (reset codes, magic links) to mint multiple sessions; verify consume is atomic
- See **AuthN/AuthZ TOCTOU** above for the full pattern catalog (revocation lag, seat double-use, approval races, ownership re-check gaps)

## Chaining Attacks

- Race + Authz/IDOR: modify or read others' resources before ownership/permission checks complete, or act on the stale grant during revocation
- Race + Business logic: violate invariants (double-refund, limit slicing, seat overrun)
- Race + CSRF: trigger parallel actions from a victim to amplify effects
- Race + Caching: stale caches re-serve privileged states after concurrent changes

## Testing Methodology

1. **Model invariants** - Conservation of value, uniqueness, single-use, authorization ("only the owner", "only once", "only while permitted") for each workflow
2. **Identify reads/writes** - Where the check happens vs where the effect commits (service, DB, cache)
3. **Baseline** - Single requests to establish expected behavior and the correct denial
4. **Concurrent requests** - Issue parallel requests with identical inputs; observe deltas (start N=5–20)
5. **Scale and synchronize** - Ramp up parallelism; use last-byte sync / HTTP/2 single-packet for tight windows
6. **Interleave for revocation races** - Fire the privileged action concurrently with the state-changing (revoke/downgrade/logout) action, not just identical copies
7. **Cross-channel** - Test across web, API, GraphQL, WebSocket
8. **Confirm durability** - Verify state changes persist and are reproducible

## Validation

1. Single/sequential request denied or yields exactly one success; N concurrent requests succeed where only one should
2. Durable state change proven (ledger entries, inventory counts, role/flag changes, extra sessions/tokens)
3. **Authorization invariant broken** — e.g. two valid sessions from one OTP, action accepted after revocation/logout, seat/entitlement cap exceeded, another user's resource mutated, a `pending`-only action executed twice
4. Reproducible across multiple runs under controlled synchronization; PoC prints a stable marker on any win (see Proving a Race)
5. Evidence across channels (e.g., REST and GraphQL) if applicable
6. Include before/after state and the exact request set used

## False Positives

- Truly idempotent operations with enforced ETag/version checks or unique constraints
- Serializable transactions or correct advisory locks/queues; atomic compare-and-set on the auth/consume step
- Visual-only glitches without durable state change
- Rate limits that reject excess with atomic counters
- Retries handled by an idempotent consumer with no duplicate side effect

## Impact

- **Authentication/authorization bypass** (multiple sessions from one credential, actions after revocation, privilege errors under concurrent updates)
- Financial loss (double spend, over-issuance of credits/refunds)
- Policy/limit bypass (quotas, single-use tokens, seat counts)
- Data integrity corruption and audit trail inconsistencies

## Pro Tips

1. For tight auth windows, prefer last-byte sync / HTTP/2 single-packet over plain threads; warm connections first
2. Start small (N=5–20), then scale; too much noise can mask the window
3. Target check-then-use code paths: authz/ownership checks, read–modify–write, endpoints with idempotency keys
4. Compare REST vs GraphQL vs WebSocket; protections often differ
5. For revocation races, interleave the action with the revoke — don't just replay identical requests
6. Check unique constraints and upsert usage; avoid relying on pre-insert checks
7. Use correlation IDs and logs to prove concurrent interleaving
8. Widen windows by adding server load or slow backend dependencies
9. Validate on production-like latency; some races only appear under real load
10. Make the PoC a single burst that prints `attack_success=`; declare `race_divergence` with `<repeat>` so the oracle re-runs it and proves the divergence (don't loop-until-win inside the script)

## Pair With

Whenever you test authorization or authentication, also test it concurrently:

- `broken_function_level_authorization`, `idor` — function/object authz that may be raced (ownership re-check gaps)
- `mfa_bypass` — OTP/MFA verify races
- `session_management` — session invalidation and concurrent-session races
- `account_takeover` — email/phone change and reset-token races
- `authentication_jwt` — refresh-token and JWKS rotation races
- `business_logic` / `fintech_logic` — invariant, limit, and ledger violations under concurrency

## Summary

Concurrency safety is a property of every path that mutates state or makes an authorization decision. If any path checks then uses without atomicity, isolation, or idempotency, parallel requests will eventually break the invariant — and when that invariant is "authorized" or "only once", the result is an access-control bypass, not just a counting bug.
