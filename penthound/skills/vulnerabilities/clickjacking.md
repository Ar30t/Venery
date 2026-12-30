---
name: clickjacking
description: Clickjacking and UI redress testing using iframe overlays, drag-and-drop tricks, and multi-step framing to bypass visual confirmations
---

# Clickjacking

Clickjacking (UI redress) tricks users into clicking hidden or disguised elements by embedding the target in a transparent or overlaid iframe, or by manipulating opacity, z-index, and pointer events. Impact ranges from liking/following actions to money transfers and account changes when combined with CSRF. Pair with `csrf` when state changes rely on cookies without robust tokens.

## Attack Surface

**Framing controls**
- Missing or weak `X-Frame-Options` (DENY/SAMEORIGIN)
- Missing or permissive `Content-Security-Policy frame-ancestors`
- Legacy `ALLOW-FROM` (deprecated but still seen)
- JSON/API responses rarely framed; HTML flows and OAuth consent screens are primary targets

**Sensitive UI actions**
- Transfers, purchases, plan upgrades, email/password change confirmations
- OAuth authorize/consent, "Connect account", API key creation
- Admin approve/reject, role assignment, delete account
- Like/follow/subscribe when monetized or reputation-critical

**Browser behaviors**
- Drag-and-drop from attacker page into framed target
- Multi-click sequences (double-click to confirm bypass)
- Mobile viewports and touch target overlap

## High-Value Targets

- Payment and wallet confirmation pages
- OAuth/SSO consent and account linking
- Settings that change email, phone, MFA, or password
- Admin panels with single-click destructive actions
- Social/share widgets that perform authenticated GET side effects

## Reconnaissance

### Frame policy inventory

For each HTML page in scope:

```http
GET /sensitive-action HTTP/1.1
Host: target.example
```

Check response headers:

- `X-Frame-Options`
- `Content-Security-Policy` (`frame-ancestors`, `default-src`)
- Whether page loads in `<iframe src="https://target...">` from attacker origin (browser or `python` + headless check)

### Action mapping

- List state-changing actions reachable with one or two clicks after login
- Note whether CSRF tokens are bound to visible form only (framing may still work if token is auto-included)
- Identify "Are you sure?" modals — test if confirm button can be framed and clicked via overlay

## Exploitation Techniques

### Basic iframe overlay

Attacker page positions iframe at 0 opacity or 1×1 pixel over decoy button; user clicks "Win prize" but hits "Transfer funds".

```html
<style>
  iframe { opacity: 0; position: absolute; top: 0; left: 0; width: 100%; height: 100%; z-index: 2; }
  .decoy { position: relative; z-index: 1; }
</style>
<iframe src="https://target.example/transfer?amount=1000"></iframe>
<button class="decoy">Click for free gift</button>
```

Host PoC on attacker-controlled origin or `file://` only when in scope; use sandbox `/workspace` for HTML PoC files.

### Clickjacking with CSRF token present

If anti-CSRF token is in form but not tied to Referer/Origin/frame policy, framed page may still submit with valid token from victim session.

### Drag-and-drop redress

Some flows accept file drop or drag target into framed UI — chain with upload or move actions.

### Double framing / nested contexts

Test whether `SAMEORIGIN` on inner pages still allows partial abuse via same-site subpaths or CDN mirrors.

## Validation Criteria

Confirmed finding requires:

1. Target page **loads in iframe** from attacker origin (or documented exception with bypass)
2. **User gesture** on attacker page causes **authenticated action** on target (or clear demo with victim session)
3. Impact described — not merely "missing X-Frame-Options" without sensitive framed action

Low severity: missing headers on static marketing pages with no sensitive actions.

## Defensive Patterns (for false positive avoidance)

- `frame-ancestors 'none'` or `'self'` in CSP
- `X-Frame-Options: DENY`
- JavaScript frame-busting (weak alone; still test)
- Re-auth step outside iframe for high-risk actions

## Tooling

- **browser** — load attacker PoC, confirm framing and click path
- **terminal + curl** — header inspection
- **python** — automate header checks across URL list from katana/httpx output

## Reporting

Include:

- Affected URL and missing/weak header values
- Minimal HTML PoC (hosted path in `/workspace` or described structure)
- Step-by-step user impact (what attacker achieves with one misclick)
- Combined note if CSRF tokens do not prevent framed submission

## Methodology Summary

1. Crawl authenticated HTML routes; collect frame headers
2. Prioritize payment, OAuth, settings, admin actions
3. Build overlay PoC for framable sensitive pages
4. Chain with CSRF when cookies drive state changes
5. Report only when framing enables real action abuse, not header hygiene alone
