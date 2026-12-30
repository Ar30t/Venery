---
name: stripe_webhooks
description: Stripe webhook security testing covering signature verification bypass, replay attacks, test-mode key misuse, and event handler logic flaws
---

# Stripe Webhooks

Security testing for Stripe payment integrations. Focus on webhook signature verification gaps, replay and race conditions, test/live key confusion, and business logic in event handlers (refunds, subscriptions, Connect transfers). Pair with `fintech_logic` for wallet/trading flows and `business_logic` for state machine abuse.

## Attack Surface

**Integration Points**
- Webhook endpoint: `POST /webhooks/stripe`, `/api/stripe/webhook`, `/billing/webhook`
- Stripe Checkout, Payment Intents, Setup Intents, Subscriptions
- Stripe Connect: account.updated, transfer.created, payout events
- Customer Portal and Billing Portal sessions
- Idempotency keys on API calls vs missing idempotency on webhook handlers

**Secrets**
- `whsec_*` webhook signing secrets (endpoint-specific)
- `sk_live_*` / `sk_test_*` secret keys
- `pk_live_*` / `pk_test_*` publishable keys (lower risk but fingerprinting)
- Connect `acct_*` account IDs in metadata

**Event Types (High Impact)**
- `checkout.session.completed`, `payment_intent.succeeded`
- `invoice.paid`, `invoice.payment_failed`
- `customer.subscription.created`, `customer.subscription.deleted`
- `charge.refunded`, `charge.dispute.created`
- `account.updated`, `payout.paid` (Connect)

## High-Value Targets

### Signature Verification

Stripe sends:
```
Header: Stripe-Signature: t=timestamp,v1=signature
Body: raw JSON event payload
```

Verification must use **raw body** and endpoint secret `whsec_*`. Common failures:
- Parsing JSON before verify (body altered)
- Using wrong secret (platform vs Connect endpoint)
- Verification disabled in dev/staging exposed to internet
- Custom HMAC instead of Stripe SDK — incorrect canonicalization
- Only checking `type` field without signature

**Test**
- Send forged events without valid signature — expect 400/401
- Replay captured valid events — expect idempotent handling / duplicate rejection
- Modify amount/metadata in body after signing — must fail verification

### Replay & Ordering

- Old events re-posted with valid signature (timestamp tolerance too wide)
- Out-of-order events: `payment_intent.succeeded` before `checkout.session.completed`
- Same `event.id` processed twice granting double credit/subscription upgrade

### Test vs Live Mode

- `sk_test_*` in production env enabling test card bypass
- Webhook endpoint accepting test events in production (livemode: false)
- Client-side using test publishable key against prod backend

### Handler Logic Flaws

- Trusting `metadata.user_id` without correlating to authenticated session
- Upgrading account tier on any `invoice.paid` without amount/plan check
- Granting credits on `payment_intent.succeeded` without verifying currency/amount
- Connect: trusting `account.id` without verifying platform ownership
- Missing amount validation on partial refunds

## Reconnaissance

**Discover endpoints**
```
# Source search
grep -r "stripe.com\|whsec_\|sk_live_\|constructEvent\|Stripe-Signature" .
# Traffic
POST paths returning 400 on malformed JSON (Stripe retry behavior)
```

**Fingerprint**
- Publishable key in frontend: `pk_live_` vs `pk_test_`
- Checkout redirect URLs and success/cancel pages

## Methodology

1. Locate webhook route and determine if signature verification exists (source or behavioral).
2. Send unsigned, wrongly signed, and tampered payloads — document acceptance.
3. Capture legitimate test event (in sandbox with test keys); attempt replay on prod endpoint.
4. Map event type → application state change; test each transition for logic bypass.
5. Check idempotency: duplicate `event.id`, concurrent delivery.
6. Trace Connect flows for cross-account payout manipulation.

## Validation

- Signature bypass must show unauthorized state change (account upgrade, order fulfilled).
- Replay must demonstrate double-spend or duplicate entitlement unless properly deduplicated.
- Logic flaws need PoC tying forged/mismatched event to concrete user benefit.

## Reporting

- Include endpoint URL, event types handled, and verification library/method.
- Note test/live key exposure locations and livemode handling.
- Recommend: Stripe SDK `constructEvent`, raw body middleware, event id dedup store, narrow event subscriptions.

## Related Skills

- `fintech_logic` — wallets, withdrawals, trading limits
- `business_logic` — payment state machines
- `race_conditions` — concurrent webhook + user action
- `authentication_jwt` — if webhook routes share session auth incorrectly
- `api_rate_limit_bypass` — flooding webhook endpoints
