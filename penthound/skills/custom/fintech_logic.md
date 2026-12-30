---
name: fintech-logic
description: Fintech and trading application security testing covering wallets, KYC tiers, limits, withdrawals, idempotency, and payment webhook abuse
---

# Fintech Business Logic

Security testing for financial, trading, wallet, and payment applications. Focus on invariant violations (balances, limits, fees), KYC/AML step bypass, withdrawal and transfer abuse, idempotency gaps, and race conditions on money-moving operations. Pair with `business_logic`, `race_conditions`, and `stripe_webhooks`.

## Attack Surface

**Core Flows**
- Account registration, KYC/verification tiers, document upload
- Deposits: bank transfer, card, crypto on-ramp, e-wallet top-up
- Trading: order placement, modification, cancellation, market/limit/stop orders
- Balances: available vs pending vs reserved funds
- Withdrawals and outbound transfers
- Fees, spreads, rebates, referral credits, promotional bonuses
- Sub-accounts, joint accounts, corporate/institutional hierarchies

**Integrations**
- Payment gateways (Stripe, Adyen, Xendit, Midtrans, etc.)
- Banking APIs, virtual accounts, payment callbacks
- Crypto custody, chain deposits, address whitelisting
- Market data feeds (usually read-only but check entitlements)

**Compliance Controls**
- Transaction limits (daily/monthly/per-transaction)
- Geo restrictions, sanctions screening hooks
- Step-up auth for high-risk actions (MFA, PIN, biometric)
- Audit trails and immutable ledger entries

## High-Value Invariants

Test whether the application **always** enforces:

| Invariant | Violation example |
|-----------|-------------------|
| Balance ≥ 0 | Double-spend, negative balance withdrawal |
| Available ≥ order amount | Spend pending-only funds |
| KYC tier ≥ action requirement | Trade/withdraw before verification |
| Limit not exceeded | Split transactions to bypass daily cap |
| Idempotent money movement | Replay deposit webhook crediting twice |
| Price/time validity | Stale quote arbitrage, after-hours trading |
| Fee consistency | Waive fees via parameter tampering |
| Ownership | Transfer from another user's wallet via IDOR |

## High-Value Targets

### Wallet & Balance Manipulation

- Concurrent buy/sell on same balance (`race_conditions`)
- Cancel order after partial fill — refund greater than debit
- Currency conversion rounding (0.001 unit repeated)
- Internal transfer between own accounts to launder limits
- "Pending" deposit treated as available for trading

### KYC / Tier Bypass

- Direct API to `/withdraw` skipping `/kyc/submit`
- Downgrade KYC check via mass assignment on `kycStatus`
- Reuse rejected KYC session token after failure
- Document upload IDOR — attach victim KYC to attacker account

### Trading Logic

- Market order at stale price during volatility halt
- Limit order triggered outside market hours
- Self-trade / wash trading without detection
- Minimum lot size bypass via fractional API params
- Short selling without margin check

### Withdrawals & Transfers

- Change payout destination after approval step
- Withdraw to unverified bank account
- Split withdrawal across accounts to evade reporting threshold
- Cancel withdrawal after funds debited but before payout sent

### Promotions & Referrals

- Double-claim signup bonus (replay, multi-account)
- Referral credit via self-referral chain
- Stack incompatible promo codes
- Negative fee / cashback greater than transaction

### Webhooks & Callbacks

- Forged deposit confirmation (see `stripe_webhooks`)
- Replay bank VA payment callback
- Amount mismatch: callback says $100, UI credited $1000

## Methodology

1. **Storyboard** every money path: deposit → trade → withdraw. Document state machine.
2. **Role matrix** — retail, verified, VIP, admin; test cross-account IDOR on all IDs.
3. **Parallel requests** on balance-changing endpoints (5–20 concurrent, bounded).
4. **Parameter tampering** — amount, currency, fee, tier, `sourceAccountId`, `idempotencyKey`.
5. **Skip steps** — call final step API without prerequisites; replay earlier steps.
6. **Webhook replay** — duplicate `event.id` / callback body with valid signature.
7. **Time manipulation** — expired quotes, session windows (only within authorized test scope).

## Validation

- Financial logic bugs require measurable impact: unauthorized credit, limit bypass, or withdrawal to attacker-controlled destination.
- Race conditions need reproducible window or statistical proof with bounded attempts.
- KYC bypass requires completing restricted action without required verification state.

## Reporting

- Include account tier, amounts, currencies, and exact API sequence.
- Quantify financial impact in test currency; note if production-equivalent.
- Map to compliance relevance (AML limits, PCI scope) without legal advice.
- Recommend: ledger atomicity, idempotency keys, server-side limit enforcement, webhook dedup.

## Related Skills

- `business_logic` — generic workflow abuse
- `race_conditions` — concurrent money operations
- `stripe_webhooks` — payment event verification
- `idor` — cross-account wallet/order access
- `mass_assignment` — tier/status field injection
- `api_rate_limit_bypass` — OTP and transfer rate limits
- `mfa_bypass` — step-up auth on withdrawals
- `owasp_api_top10` — API6 sensitive business flows
