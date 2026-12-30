---
name: vue
description: Security testing playbook for Vue.js SPAs covering v-html, template/CSTI injection, exposed config, and client-trust flaws
---

# Vue.js

Security testing for Vue.js (2/3) single-page applications (and Nuxt client components). Vue auto-escapes mustache interpolation, so risk concentrates in `v-html`, runtime template compilation (CSTI), `:href`/URL bindings, exposed build-time config, and client-side authorization assumptions.

## Attack Surface

**Client**
- Directives: `v-html`, `v-bind`/`:` attribute bindings, dynamic components (`<component :is>`)
- Runtime template compilation (full build vs runtime-only build)
- Router (`vue-router`) guards, hidden admin routes
- State (Vuex/Pinia), localStorage/sessionStorage token handling

**Build & Data**
- `import.meta.env.VITE_*` / `process.env.VUE_APP_*` baked into the bundle
- Source maps, third-party libs, npm dependencies

## High-Value Targets

- `v-html` bound to user/remote data (XSS)
- Runtime template compilation from input (CSTI → XSS)
- Secrets/keys/endpoints in `VITE_*`/`VUE_APP_*` env or source maps
- Router guards assumed to enforce authorization
- Tokens in localStorage

## Reconnaissance

- Pull bundles and source maps; identify Vue version (2 vs 3) and Vite/webpack
- grep for `v-html`, `VITE_`, `VUE_APP_`, API URLs, keys, `compile(`, `:is=`
- Enumerate routes/guards including admin/hidden routes
- Inspect storage for tokens; map backend APIs (the real boundary)

## Key Vulnerabilities

### XSS via v-html / Bindings

- `v-html="userInput"` renders raw HTML without escaping → XSS
- Markdown/rich-text rendered into `v-html` without DOMPurify (or misconfigured)
- `:href="userInput"` allowing `javascript:` URLs
- `<component :is="userControlled">` enabling unexpected component/HTML rendering
- Load skill `xss` for payloads/bypasses

### Client-Side Template Injection (CSTI)

- Compiling templates at runtime from user input (full build includes the compiler)
- Server reflecting input into a Vue-interpolated context (`{{ }}`) → expression injection
- Render functions / JSX built from untrusted data

### Config / Secret Exposure

- `VITE_*` and `VUE_APP_*` env vars are compiled into the public bundle
- API keys, third-party secrets, internal endpoints, feature flags exposed
- Production source maps leaking source
- Server-side secrets (signing keys) in client code are critical

### Client-Side Authorization Illusion

- `beforeEach`/`beforeEnter` guards and `v-if="isAdmin"` hide UI but not APIs
- Role logic only client-side
- Test backend endpoints directly regardless of guards

### Token & Session Handling

- JWTs in localStorage → XSS-exfiltratable (load skills `authentication_jwt`, `xss`)
- Tokens in URL/hash leaking via referrer/history
- Axios interceptors attaching tokens to cross-origin requests

### Dependencies & Cross-Origin

- Vulnerable npm packages; prototype pollution (load skill `prototype_pollution`)
- Dependency confusion (load skill `dependency_confusion`)
- `postMessage` handlers without origin checks; open redirects in routing (load skill `open_redirect`)

## Testing Methodology

1. **Pull source** - Bundles/source maps; identify version/build; grep for sinks/secrets
2. **XSS sinks** - Trace data into `v-html`, `:href`, `<component :is>`
3. **CSTI** - Runtime template compilation and reflected `{{ }}` contexts
4. **Config secrets** - Inspect `VITE_*`/`VUE_APP_*` and source maps
5. **Authz reality check** - Call backend APIs directly, bypassing guards
6. **Token handling** - Storage, interceptor scope, URL leakage
7. **Dependencies/cross-origin** - Known vulns, postMessage, redirects

## Validation

1. XSS: demonstrate execution via a specific `v-html`/binding path
2. CSTI: show expression evaluation from injected input
3. Secrets: present the exposed value and source-map leak
4. Authz: show a direct API call succeeding for a UI-hidden action

## False Positives

- Mustache interpolation (auto-escaped) — not XSS
- `v-html` fed only static/sanitized (DOMPurify) content
- `VITE_*`/`VUE_APP_*` values that are intentionally public config
- Guards backed by real server-side authorization
- Public client identifiers mistaken for secrets

## Impact

- XSS → token theft and account takeover
- Backend secret exposure → severe compromise
- Authorization bypass when the server trusts client guards

## Pro Tips

1. `v-html` is the Vue XSS sink — grep for it and trace its data source
2. Full (runtime-compiler) builds enable CSTI; reflected `{{ }}` contexts are direct XSS
3. `VITE_*`/`VUE_APP_*` env is public — server secrets there are findings
4. Router guards and `v-if` are UX, not security; test APIs directly
5. Check axios interceptors don't leak tokens to cross-origin endpoints
6. localStorage JWTs turn any XSS into ATO — note storage choice
7. Pair with `xss` and `authentication_jwt` for depth

## Summary

Vue auto-escapes interpolation, concentrating XSS risk in `v-html`, dynamic components, and runtime template compilation, while build config and source maps expose client-embedded secrets. Sanitize all raw-HTML sinks, keep secrets server-side, disable production source maps, and enforce authorization on the backend regardless of router guards.
