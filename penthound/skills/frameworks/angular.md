---
name: angular
description: Security testing playbook for Angular SPAs covering template injection, bypassSecurityTrust, sanitizer gaps, and client-trust
---

# Angular

Security testing for Angular (2+) single-page applications. Angular's template sanitizer and contextual auto-escaping block most XSS, so risk concentrates in `bypassSecurityTrust*` misuse, client-side template injection (CSTI) in dynamic templates, exposed environment config, and client-side authorization assumptions.

## Attack Surface

**Client**
- Templates and bindings: `[innerHTML]`, property/attribute bindings, `DomSanitizer`
- `bypassSecurityTrustHtml/Script/Url/ResourceUrl/Style`
- Dynamic component/template compilation (`@angular/compiler` at runtime)
- Routing with guards (`CanActivate`), lazy modules, hidden admin routes

**Build & Data**
- `environment.ts`/`environment.prod.ts` baked into the bundle
- Source maps, `main.*.js`, third-party libs, npm dependencies

## High-Value Targets

- `bypassSecurityTrust*` called on user/remote data
- Runtime template compilation from input (CSTI → XSS, historically AngularJS sandbox escapes)
- Secrets/keys/endpoints in `environment.prod.ts` or source maps
- Route guards assumed to enforce authorization
- Tokens stored in localStorage

## Reconnaissance

- Pull bundles and any source maps; identify Angular version
- grep for `bypassSecurityTrust`, `innerHTML`, `DomSanitizer`, `environment`, API URLs, keys
- Enumerate routes/guards and lazy-loaded admin modules
- Inspect storage for tokens; map backend APIs (the real boundary)
- Note legacy AngularJS (1.x) presence — different, weaker sanitization and historic sandbox escapes

## Key Vulnerabilities

### Sanitizer Bypass / XSS

- `this.sanitizer.bypassSecurityTrustHtml(userInput)` rendered via `[innerHTML]`
- `bypassSecurityTrustResourceUrl` on user data → `iframe`/`script` src injection
- `bypassSecurityTrustUrl` enabling `javascript:` URLs
- Style/URL trust bypasses leading to data exfiltration
- Load skill `xss` for exploitation

### Client-Side Template Injection (CSTI)

- Building Angular templates from user input and compiling at runtime
- AngularJS (1.x): `{{constructor.constructor('alert(1)')()}}` style sandbox escapes (sandbox removed in 1.6 — direct expression injection)
- Server reflecting input into an Angular-interpolated context (`{{ }}`)

### Config / Secret Exposure

- `environment.prod.ts` values compiled into the bundle are public
- API keys, third-party secrets, internal endpoints, feature flags exposed
- Production source maps leaking source and comments
- Any server-side secret (signing keys) in client code is critical

### Client-Side Authorization Illusion

- `CanActivate` guards and `*ngIf="isAdmin"` hide UI but do not protect APIs
- Role/permission logic only in the client
- Test backend endpoints directly regardless of guards

### Token & Session Handling

- JWTs in localStorage → XSS-exfiltratable (load skills `authentication_jwt`, `xss`)
- Tokens in URL leaking via referrer/history
- HttpInterceptor adding tokens to cross-origin requests (token leak to third parties)

### Dependencies & Cross-Origin

- Vulnerable npm packages; prototype pollution (load skill `prototype_pollution`)
- Dependency confusion (load skill `dependency_confusion`)
- `postMessage` handlers without origin checks; open redirects in routing (load skill `open_redirect`)

## Testing Methodology

1. **Pull source** - Bundles/source maps; identify version; grep for sinks/secrets
2. **Sanitizer bypass** - Trace user/remote data into `bypassSecurityTrust*` and `[innerHTML]`
3. **CSTI** - Look for runtime template compilation / reflected `{{ }}` contexts (esp. AngularJS)
4. **Config secrets** - Inspect `environment` and source maps for sensitive values
5. **Authz reality check** - Call backend APIs directly, bypassing guards
6. **Token handling** - Storage, interceptor scope, URL leakage
7. **Dependencies/cross-origin** - Known vulns, postMessage, redirects

## Validation

1. XSS: demonstrate execution via a specific `bypassSecurityTrust*`/`[innerHTML]` path
2. CSTI: show expression evaluation from injected input
3. Secrets: present the exposed value and source-map leak
4. Authz: show a direct API call succeeding for a UI-hidden action

## False Positives

- Default Angular binding/interpolation (sanitized) — not XSS
- `bypassSecurityTrust*` used only on trusted/static content
- `environment` values that are intentionally public client config
- Guards backed by real server-side authorization
- Public client identifiers (OAuth client_id) mistaken for secrets

## Impact

- XSS → token theft and account takeover
- Backend secret exposure → severe compromise
- Authorization bypass when the server trusts client guards
- Token leakage via over-broad HttpInterceptor

## Pro Tips

1. Angular XSS is almost always a `bypassSecurityTrust*` misuse — grep for it first
2. AngularJS (1.x) is far weaker; reflected `{{ }}` contexts can be direct XSS
3. `environment.prod.ts` is public — treat server secrets there as findings
4. Route guards and `*ngIf` are UX, not security; test APIs directly
5. Check HttpInterceptors don't attach auth tokens to third-party/cross-origin calls
6. localStorage JWTs make any XSS an ATO — note storage choice
7. Pair with `xss` and `authentication_jwt` for depth

## Summary

Angular's sanitizer neutralizes most XSS, so findings cluster around `bypassSecurityTrust*` misuse, runtime template injection (especially legacy AngularJS), exposed build config, and client-side authorization that the backend fails to enforce. Audit trust-bypass calls, keep secrets off the client, and verify server-side authorization independently of guards.
