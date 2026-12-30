---
name: cloudflare
description: Cloudflare security testing for origin IP exposure, WAF bypass, misconfigured rules, and Workers/R2/Access flaws
---

# Cloudflare

Security testing for applications behind Cloudflare (CDN/WAF/proxy) and Cloudflare's own products (Workers, R2, Pages, Access, Tunnel). The most common issue is reaching the origin directly to bypass all Cloudflare protections; beyond that, WAF bypasses, rule misconfigurations, and Workers/Access flaws matter.

## Attack Surface

**Edge / Proxy**
- DNS proxying ("orange cloud"), WAF, rate limiting, bot management
- Cache rules, page rules, transform/redirect rules, firewall/custom rules
- TLS settings (Flexible mode), `CF-Connecting-IP`/`X-Forwarded-For` trust

**Products**
- Workers (edge JS) and Workers KV/D1, R2 object storage
- Cloudflare Access (Zero Trust), Tunnel (cloudflared)
- Pages (static hosting + functions)

## High-Value Targets

- Origin server IP (bypasses WAF/rate limits entirely)
- WAF rules protecting injectable endpoints
- Workers handling auth/proxying with logic flaws
- Public/misconfigured R2 buckets
- Cloudflare Access policies (auth bypass)

## Origin IP Discovery (the key issue)

- Historical DNS records (SecurityTrails, DNSdumpster, crt.sh certificate transparency)
- Subdomains not proxied through Cloudflare (`direct.`, `origin.`, `mail.`, `dev.`, `ftp.`)
- SPF/MX records and email headers revealing origin
- SSL certificate matching on Shodan/Censys (search by cert hash / favicon hash)
- Server-side request (SSRF) or app behavior leaking real IP; verbose errors
- `Host`-header access to origin once IP is found: `curl -H 'Host: target.com' https://<origin-ip>` (bypasses CF)

## Key Vulnerabilities

### Origin Exposure & Bypass

- Origin reachable directly by IP with the right `Host` header → all CF protections bypassed
- Origin not restricting inbound to Cloudflare IP ranges / not using Authenticated Origin Pulls
- Flexible TLS mode: CF↔origin over HTTP (cleartext, MitM on that leg)

### WAF Bypass

- Payload encoding/obfuscation, chunked/multipart, parameter pollution (load skill `http_parameter_pollution`)
- Case/whitespace/comment evasion of managed rules
- Newer endpoints/methods not covered by rules
- Direct-to-origin to skip the WAF entirely (most reliable)

### Header Trust / Spoofing

- App trusting `CF-Connecting-IP`/`X-Forwarded-For` from non-CF sources (when origin not locked down) → IP spoofing, ACL bypass
- `CF-Connecting-IP` injection for rate-limit/geo bypass

### Workers Flaws

- Workers performing SSRF on user-controlled URLs (load skill `ssrf`)
- Auth/proxy logic in Workers bypassable (path/host confusion)
- Secrets in Worker environment leaked via errors/logs
- KV/D1 injection or missing authorization

### R2 / Storage

- Public buckets or overly broad access; predictable object keys (load skill `idor`)
- Misconfigured CORS / signed URL reuse

### Cloudflare Access (Zero Trust)

- Policies with overly broad rules (any email domain, missing identity checks)
- Service tokens leaked; bypass via direct origin (if origin not enforcing Access JWT)
- `Cf-Access-Jwt-Assertion` not validated at origin → Access bypass by reaching origin directly

## Testing Methodology

1. **Confirm Cloudflare** - `Server: cloudflare`, `CF-Ray` header, NS records
2. **Find origin IP** - Cert transparency, historical DNS, non-proxied subdomains, Shodan/Censys, email headers
3. **Direct-to-origin** - Access origin by IP with correct Host; confirm WAF/rate-limit bypass
4. **WAF testing** - Compare blocked-via-CF vs allowed-direct; try encoding/HPP evasions
5. **Header trust** - Spoof `CF-Connecting-IP`/`XFF` against origin
6. **Workers/R2** - SSRF, auth logic, public buckets, key enumeration
7. **Access** - Policy strictness; verify origin enforces Access JWT (no direct bypass)

## Validation

1. For origin exposure, show direct IP access returning the app and bypassing WAF/rate limits
2. For WAF bypass, show a payload blocked via CF but accepted (direct or via evasion)
3. For Access bypass, show protected content reachable without Access auth (via origin)
4. Document the origin IP discovery method and exact requests

## False Positives

- Origin firewalled to Cloudflare IP ranges + Authenticated Origin Pulls (direct access fails)
- WAF "bypass" that the origin app independently blocks anyway
- `CF-Connecting-IP` only trusted when sourced from CF (origin locked down)
- R2 buckets that are actually private / properly signed
- Access enforced at origin via validated JWT (no direct bypass)

## Impact

- Complete bypass of WAF, DDoS, and rate-limiting protections via origin exposure
- Direct exploitation of origin vulnerabilities otherwise shielded by CF
- IP spoofing and ACL/geo bypass via header trust
- SSRF/data exposure through Workers and R2

## Pro Tips

1. Finding the origin IP is the single highest-impact test — it neutralizes all of Cloudflare
2. Certificate transparency (crt.sh) and non-proxied subdomains are the most reliable origin leaks
3. Always verify the origin restricts inbound to CF ranges + Authenticated Origin Pulls
4. WAF bypass is easiest by simply going direct-to-origin
5. Origins must independently validate `Cf-Access-Jwt-Assertion`, or Access is bypassable
6. Don't trust `CF-Connecting-IP`/`XFF` unless the origin only accepts CF traffic
7. Pair with `ssrf`, `idor`, and `http_parameter_pollution`

## Summary

Cloudflare protections only apply to traffic that actually goes through Cloudflare, so an exposed origin IP undermines the entire stack. Confirm the origin is locked to Cloudflare IPs with authenticated origin pulls, validate edge JWTs at the origin, and treat Workers/R2/Access as independent application surfaces.
