---
name: redos
description: Regular expression denial of service testing for catastrophic backtracking in user-reachable regexes
---

# ReDoS (Regular Expression Denial of Service)

ReDoS exploits regex engines that use backtracking. A vulnerable pattern combined with a crafted input causes super-linear (often exponential) matching time, hanging a request thread and degrading or denying service. Focus on user-reachable regexes whose evaluation time you can amplify with small inputs.

## Attack Surface

**Scope**
- Server-side input validation (email, URL, phone, password policy regex)
- Search/filter, log parsing, and templating that compile user-influenced patterns
- Content-type/parser regexes (markdown, BBCode, sanitizers)
- WAF/proxy regex rules and SSR rendering paths
- Client-side regexes that block the UI thread (lower severity)

**Engine Notes**
- Backtracking engines: PCRE, Java, .NET, JavaScript, Python `re`, Ruby (Onigmo)
- Linear engines (generally safe): RE2 (Go default `regexp`, also used by some Node libs), Rust `regex`

## Vulnerable Pattern Shapes

- Nested quantifiers: `(a+)+`, `(a*)*`, `(a|aa)+`, `(.*)*`
- Quantified overlapping alternation: `(a|a)*`, `(\d+)*$`
- Adjacent ambiguous groups: `(a+)+b`, `^(\w+\s?)*$`
- Anchored validators with optional trailing: `^([a-zA-Z0-9]+)*@`
- Real-world: many email/URL validators, `(.*,)*`, `([a-z]+)+$`

## Attack Inputs

- A long run of the repeated atom plus a final non-matching char forces maximal backtracking
- Example for `^(a+)+$`: `"a"*30 + "!"` → exponential blowup
- For `(\d+)*$`: `"1"*40 + "x"`
- Tune length to push response time into seconds without tripping length limits

## Key Vulnerabilities

### Server Thread Exhaustion

- Single crafted request pins a CPU core; few concurrent requests exhaust the pool
- Synchronous regex in request path (Node single-thread is especially fragile)

### Amplification Points

- Regex applied per-item over a list/array the attacker sizes
- Regex run on each header/field; multiply by request count
- Recompiled patterns inside loops magnify cost

## Testing Methodology

1. **Inventory regexes** - White-box: grep for `RegExp`, `re.compile`, `Pattern.compile`, `preg_*`, validators
2. **Identify reachable ones** - Patterns fed (partly) by user input or applied to user input
3. **Spot vulnerable shapes** - Nested/overlapping quantifiers, ambiguous alternation
4. **Craft inputs** - Repeated atom + breaking char; scale length and measure latency
5. **Measure curve** - Confirm super-linear growth (e.g., +5 chars → ~2x time)
6. **Assess concurrency** - Estimate requests needed to exhaust the worker pool
7. **Bound impact** - Use the smallest input proving the slowdown; avoid full outages in prod

## Validation

1. Show response time grows super-linearly with input length for a specific endpoint/field
2. Tie the slowdown to a concrete regex (white-box) or demonstrate input-controlled latency (black-box)
3. Provide the exact payload and a latency table (length vs time)
4. Estimate DoS feasibility (concurrency to saturate) without actually taking the service down

## False Positives

- Engines using linear matching (Go `regexp`/RE2, Rust `regex`) — no catastrophic backtracking
- Slowdowns caused by large input size alone (linear), not backtracking (verify the curve shape)
- Patterns with possessive quantifiers/atomic groups that prevent backtracking
- Strict input length limits that cap evaluation time below impact thresholds
- General server latency unrelated to the regex (control with a benign same-length input)

## Impact

- Denial of service: thread/CPU exhaustion from small, cheap requests
- Cascading failures and increased cost (autoscaling, timeouts) under modest attacker effort
- Targeted single-endpoint outages affecting availability SLAs

## Pro Tips

1. Prove the super-linear curve — that distinguishes ReDoS from plain large-input slowness
2. Email/URL/password validators are the most common offenders
3. A breaking final character (not matching the pattern) maximizes backtracking
4. Node.js and other single-threaded runtimes amplify impact dramatically
5. Recommend RE2/linear engines, input length caps, atomic groups, or timeouts as fixes
6. Look for per-item regexes over attacker-sized arrays for cheap amplification
7. Keep test payloads short enough to demonstrate without causing a real outage

## Summary

Backtracking regex engines turn small malicious strings into massive CPU costs when patterns contain nested or ambiguous quantifiers. Audit user-reachable regexes for these shapes and mitigate with linear engines, input limits, or evaluation timeouts.
