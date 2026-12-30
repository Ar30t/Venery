---
name: react
description: Security testing playbook for React SPAs covering dangerouslySetInnerHTML, XSS sinks, exposed secrets, and client-trust flaws
---

# React

Security testing for React single-page applications (and Next.js client components; for SSR/server specifics load skill `nextjs`). React auto-escapes JSX, so the risk concentrates in explicit HTML injection sinks, `href`/URL handling, exposed build-time secrets, client-side authorization assumptions, and dependency risk.

## Attack Surface

**Client**
- `dangerouslySetInnerHTML`, `ref`-based direct DOM manipulation
- URL/attribute sinks: `<a href>`, `<img src>`, `window.location`, `dangerously`-rendered markdown
- Client-side routing and "hidden" admin routes
- State, redux/store, localStorage/sessionStorage token handling

**Build & Data**
- Bundled JS, source maps, `process.env.REACT_APP_*` baked into the bundle
- API calls (the real authz boundary), third-party scripts, npm dependencies

## High-Value Targets

- `dangerouslySetInnerHTML` fed by user/remote data (XSS)
- Markdown/HTML renderers (`marked`, `react-html-parser`, `dompurify` misuse)
- Secrets/API keys embedded in the bundle or exposed via source maps
- Client-side route guards assumed to enforce authorization
- Tokens stored in localStorage (XSS-exfiltratable)

## Reconnaissance

- Load the app; pull JS bundles and source maps (`.map`) for original source
- `grep` bundle for `dangerouslySetInnerHTML`, `REACT_APP_`, API base URLs, keys, feature flags
- Enumerate client routes (React Router config) including admin/hidden routes
- Inspect storage (localStorage/sessionStorage/cookies) for tokens
- Map all backend API endpoints the app calls (the actual security boundary)

## Key Vulnerabilities

### XSS Sinks

- `dangerouslySetInnerHTML={{__html: userInput}}` without sanitization
- `href`/`src` set to `javascript:` URLs (React allows `javascript:` in some attribute contexts)
- Markdown-to-HTML rendering without DOMPurify, or DOMPurify misconfigured (allowing `onload`, SVG)
- `ref` DOM injection (`el.innerHTML = ...`)
- Server-provided HTML rendered raw
- Load skill `xss` for payloads and bypasses

### Secret Exposure

- `process.env.REACT_APP_*` and any client env vars are public in the bundle
- API keys, third-party secrets, internal endpoints baked into JS
- Source maps deployed to production revealing full source and comments
- Hardcoded credentials, JWT signing secrets (critical) in client code

### Client-Side Authorization Illusion

- Hiding UI/routes for unauthorized users without server enforcement
- Feature flags / role checks done only in the client
- "Admin" API endpoints assumed safe because the UI hides them (test directly)

### Token & Session Handling

- JWT/access tokens in localStorage → stolen via any XSS (load skills `authentication_jwt`, `xss`)
- Tokens in URL/hash leaking via referrer/history
- Missing token expiry/rotation handling

### Dependency & Supply Chain

- Vulnerable npm packages (prototype pollution, XSS in components) (load skill `prototype_pollution`)
- Dependency confusion on private packages (load skill `dependency_confusion`)
- Compromised third-party scripts / lack of SRI

### postMessage / Cross-Origin

- `window.addEventListener('message')` handlers without origin validation
- Open redirects via client routing of `?next=`/`?redirect=` (load skill `open_redirect`)

## Testing Methodology

1. **Pull source** - Bundles + source maps; grep for sinks, secrets, endpoints
2. **XSS sinks** - Trace user/remote data into `dangerouslySetInnerHTML`, href, markdown
3. **Secrets** - Identify exposed keys/env vars; flag any server-side secret in client code
4. **Authz reality check** - Call backend APIs directly, bypassing the UI/route guards
5. **Token handling** - Storage location, exposure, expiry
6. **postMessage/redirect** - Origin validation, open redirects
7. **Dependencies** - Audit for known-vulnerable packages and SRI

## Validation

1. XSS: demonstrate script execution via a specific sink and payload
2. Secrets: show the exposed key/source map and its sensitivity
3. Authz: show a direct API call succeeding for an action the UI hides (server-side gap)
4. Document the file/sink, payload, and exposed data

## False Positives

- JSX-rendered values (auto-escaped) — not XSS
- `dangerouslySetInnerHTML` fed only static/sanitized (DOMPurify) content
- `REACT_APP_*` values that are intentionally public (e.g., a public API base URL)
- Client-side route hiding that IS backed by server-side authorization
- Bundle "secrets" that are public client identifiers (e.g., OAuth public client_id)

## Impact

- XSS → token theft, account takeover, action-on-behalf
- Backend secret exposure (signing keys, third-party API keys) → severe compromise
- Authorization bypass when server relies on client-side checks

## Pro Tips

1. React's auto-escaping means XSS lives almost entirely at `dangerouslySetInnerHTML` and URL sinks
2. The bundle is public — any server-side secret there is a finding; deployed source maps leak everything
3. Always test backend APIs directly; client route guards are not security
4. localStorage tokens turn any XSS into full account takeover — note storage choice
5. DOMPurify is only safe if configured to strip event handlers and dangerous SVG
6. Validate `postMessage` handlers for origin checks
7. Pair with `nextjs` for SSR/data-fetching and `xss` for sink exploitation

## Summary

React shifts XSS risk to a few explicit sinks and turns the client bundle into a public artifact. Sanitize all HTML sinks, keep secrets server-side, deny production source maps, and enforce every authorization decision on the backend rather than in client routing.
