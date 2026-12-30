---
name: http_parameter_pollution
description: HTTP Parameter Pollution testing for parser differentials, filter/WAF bypass, and authorization confusion
---

# HTTP Parameter Pollution (HPP)

HPP supplies the same parameter multiple times (in query, body, or both) to exploit differences in how layers select which value wins. A WAF may inspect the first occurrence while the app uses the last, or a proxy and backend disagree, enabling filter bypass, authorization confusion, and logic abuse.

## Attack Surface

**Scope**
- Any endpoint with query/body parameters, especially across a proxy/WAF + app stack
- Multi-tier architectures (CDN/WAF → gateway → app) with different parsers
- Frameworks that merge query and body params into one map

**Parser Selection Behavior (which duplicate wins)**
- PHP/Apache: last occurrence
- ASP.NET: comma-concatenated values
- JSP/Tomcat, Servlet `getParameter`: first occurrence
- Python (Flask `request.args.get`): first; `getlist` sees all
- Node/Express (qs): array unless configured; `?a=1&a=2` → `['1','2']`
- Go net/http: first via `r.FormValue`; all via `r.Form[...]`

## Key Vulnerabilities

### Filter / WAF Bypass

- WAF inspects first value, backend uses last (or vice versa): `?q=safe&q=<payload>`
- Split a malicious value across duplicates so neither copy alone trips signatures, but concatenation reassembles it (ASP.NET comma-join)
- Smuggle SQLi/XSS payloads through duplicate keys when the inspected copy is benign

### Authorization / Logic Confusion

- `?user_id=victim&user_id=attacker` resolved differently by auth check vs data layer → IDOR
- Price/quantity/role parameters where validation reads one copy and processing reads another
- `?role=user&role=admin` if a later layer trusts the last value

### Query vs Body Precedence

- Same key in query string and POST body; frameworks differ on precedence
- Override server-side defaults by adding a conflicting copy in the other location

### Array/Type Confusion

- `?id=1&id=2` becomes an array; downstream code expecting a string crashes or mis-handles
- Combine with mass assignment / type juggling for deeper impact

## Bypass Techniques

- Mix locations: duplicate in query and body to span parsers
- Encoding variance: `a[]=`, `a=1;a=2`, semicolon separators (legacy)
- Whitespace/case in keys where normalization differs
- Insert the malicious copy where the inspecting layer is least likely to read it

## Testing Methodology

1. **Fingerprint stack** - Identify server/framework to predict duplicate-selection behavior
2. **Baseline** - Single-parameter request and observe value used
3. **Duplicate probe** - Send two values; determine which one the app acts on (echo, behavior, error)
4. **Cross-layer** - Place benign first, payload second (and reverse) to find WAF vs app split
5. **Authorization** - Duplicate identity/role/price params; check for IDOR/privilege confusion
6. **Query vs body** - Conflicting copies across locations
7. **Chain** - Use the confirmed selection to smuggle SQLi/XSS/IDOR payloads past filters

## Validation

1. Demonstrate which value each layer uses (distinct observable outcomes per copy)
2. For WAF bypass, show a payload blocked when single but allowed when polluted
3. For authz, show cross-user/privileged action enabled by the duplicate parameter
4. Document exact parameter placement, encoding, and the stack behavior exploited

## False Positives

- App consistently uses one copy and rejects the other with no security impact
- Frameworks that reject duplicate parameters outright (400) — no differential
- "Array" behavior that is handled safely and changes nothing meaningful
- WAF and app agreeing on the same occurrence (no split to exploit)

## Impact

- WAF/filter bypass enabling SQLi, XSS, or command injection delivery
- IDOR and privilege escalation via identity/role parameter confusion
- Business-logic abuse (pricing, quotas) and request smuggling enablement

## Pro Tips

1. Always identify the stack first — selection behavior is framework-specific
2. The classic win is benign-first / payload-last against first-value WAFs
3. ASP.NET comma-concatenation lets you split a signature across duplicates
4. Pollute across query AND body to hit different parsers in one request
5. Pair HPP with IDOR/mass-assignment for high-impact authorization findings
6. Test `getParameter` vs `getParameterValues` style differences in white-box code
7. Combine with HTTP request smuggling research when a proxy/app desync is suspected

## Summary

When multiple layers parse duplicate parameters differently, attackers route malicious values to whichever layer is weakest. Normalize and reject duplicate parameters consistently across the whole stack, and read identity/authorization values from a single trusted source.
