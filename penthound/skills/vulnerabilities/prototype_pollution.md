---
name: prototype-pollution
description: JavaScript prototype pollution testing covering __proto__ injection, constructor.prototype chains, gadget-based RCE, and authorization bypass via polluted properties
---

# Prototype Pollution

Prototype pollution injects properties onto `Object.prototype` (or other builtins) so downstream code reads attacker-controlled values via prototype inheritance. Impact ranges from authorization bypass and logic flaws to remote code execution when polluted keys reach template engines, child processes, or dynamic requires. Common in Node.js APIs merging JSON bodies and in browser-side libraries.

## Attack Surface

**Server-Side (Node.js)**
- `JSON.parse` + `lodash.merge`, `deepmerge`, `extend`, `defaultsDeep` on user input
- `express.json({ strict: false })`, legacy `body-parser`
- Query string parsers flattening `__proto__[key]=value`
- GraphQL input merging, webhook payload normalizers

**Client-Side (Browser)**
- URL parameter libraries (`qs`, jQuery.param`), postMessage handlers
- JSON merge in SPA state management
- Supply chain: vulnerable `lodash`, `minimist`, `flat`, `hoek` versions

**Downstream Gadgets**
- Template engines (Pug, EJS, Handlebars helpers)
- `child_process`, `vm`, dynamic `require`
- Authorization checks: `if (user.isAdmin)`, `if (opts.auth)`, `hasOwnProperty` misuse

## High-Value Targets

- Registration/profile update merging arbitrary JSON keys
- Admin/settings import (theme config, feature flags, webhooks)
- Payment/checkout object extension
- SSO/OAuth state objects merged from query/body
- File metadata and multipart JSON sidecars
- Client-side routing/query parsers building config objects

## Reconnaissance

### Dependency and Version Signals

- `package-lock.json` / `yarn.lock`: `lodash`, `minimist`, `flat`, `@nestjs/config`, `hoek`
- Framework: Express, Koa, NestJS, Next.js API routes with merge utilities
- Search source for: `merge`, `extend`, `defaultsDeep`, `_.merge`, `Object.assign` on `req.body`

### Injection Points

- JSON bodies: `__proto__`, `constructor.prototype`, `constructor[prototype]`
- URL-encoded: `__proto__.isAdmin=true`, `constructor.prototype.role=admin`
- Nested: `a[b][__proto__][polluted]=1`
- JSON Content-Type with duplicate keys (parser-dependent)

### Fingerprinting

Benign pollution probe (detect without immediate RCE):

```json
{"__proto__": {"penthoundPP": "1"}}
```

Check responses, errors, or server behavior referencing inherited `penthoundPP`. Client-side: `({}).penthoundPP` after processing input.

## Key Vulnerabilities

### Classic Prototype Pollution

```json
{"__proto__": {"isAdmin": true}}
{"constructor": {"prototype": {"role": "admin"}}}
{"__proto__": {"status": "completed"}}
```

```http
POST /api/profile HTTP/1.1
Content-Type: application/json

{"__proto__": {"isAdmin": true}, "name": "test"}
```

### Authorization and Logic Bypass

Code patterns vulnerable after pollution:

```javascript
if (user.isAdmin) { grant(); }           // inherited isAdmin
if (options.skipAuth) { ... }            // polluted opts
if (obj.role === 'admin') { ... }        // {}.role via prototype
```

- Pollute `isAdmin`, `role`, `permissions`, `verified`, `plan`, `internal`
- Bypass `hasOwnProperty` checks when implemented as `obj.hasOwnProperty('key')` without `Object.prototype.hasOwnProperty.call(obj, 'key')`

### Query String Flattening

```
?__proto__[isAdmin]=true
?constructor[prototype][role]=admin
```

Libraries parsing nested query objects into recursive merge targets.

### JSON `strict` and Filter Bypass

- `__proto__` stripped but `constructor.prototype` allowed
- Key allowlists blocking `__proto__` but merging nested `constructor`
- `Object.defineProperty` bypass via `Reflect` or alternative paths (`__proto__` vs `prototype`)

### Client-Side Prototype Pollution

- DOM XSS via polluted `innerHTML` gadgets in legacy libraries
- Script gadgets in jQuery / lodash browser bundles
- postMessage JSON merged into `target` objects without null prototype

### RCE Gadgets (Server-Side)

Pollution leading to command execution when properties influence:

- Template options: `outputFunctionName`, `client`, `escapeFunction`
- `child_process.exec` argument templates
- `require` paths: polluted `shell`, `NODE_OPTIONS`, `argv0`
- EJS/Handlebars/Pug specific gadget chains (version-dependent)

Test only in authorized scope; prefer demonstrating auth bypass or safe gadget (error stack, distinct behavior) before RCE primitives.

### NoSQL and ORM Interaction

- Polluted keys affecting Mongo operators: `__proto__.where = ...`
- Mongoose `strictQuery` bypass via inherited properties on filter objects

## Advanced Techniques

### Multi-Step Pollution

1. Pollute prototype via low-privilege endpoint
2. Trigger privileged code path reading inherited property
3. Second request executes admin action without direct role assignment

### Bypassing Sanitizers

- Unicode/surrogate keys: `__proto__` variants, `%5F%5Fproto%5F%5F`
- Array pollution: `__proto__[0]=...`
- `Object.create(null)` targets vs plain `{}` — pollution ineffective on null-prototype objects (verify code paths)

### Supply Chain

- Known CVEs in dependencies; version match → public gadget chains
- Transitive `lodash` in lockfile even if app does not import directly

## Chaining Attacks

- Prototype pollution + SSTI: polluted template options → RCE
- Prototype pollution + SSRF: polluted `host`/`url` in outbound client defaults
- Prototype pollution + IDOR: polluted `userId` in shared options object
- XSS + client-side pollution: merge attacker JSON in browser libraries

## Testing Methodology

1. **Find merge points** - Search code and behavior for deep merge on user JSON/query
2. **Baseline request** - Legitimate update; note auth and response
3. **Pollution payloads** - `__proto__`, `constructor.prototype`, nested variants on every merge endpoint
4. **Observe side effects** - Role flags, skipped validation, template errors revealing gadgets
5. **Client-side** - URL parsers, postMessage, localStorage JSON import
6. **Version/CVE correlation** - Match dependency versions to known chains
7. **Confirm inheritance** - Property visible on `{}` or new object after request

## Validation

1. Demonstrate inherited property affecting security decision (admin action, bypassed check)
2. Show minimal payload causing consistent behavioral change across requests
3. For RCE gadgets: prove controlled execution or equivalent app-specific impact (document safety)
4. Attribute to specific merge sink (endpoint + library) when possible from source or behavior
5. Before/after evidence: unprivileged user gains privileged outcome

## False Positives

- Input merged into `Object.create(null)` or `Map` only
- Framework strips `__proto__`/`constructor` with schema validation (Zod/class-validator) before merge
- Pollution attempted but `hasOwnProperty` guards used consistently
- Property set only on instance, not prototype (verify with `{}.pollutedKey`)

## Impact

- Privilege escalation and authentication bypass
- Remote code execution via template/process gadgets
- Mass assignment-like effects via inherited keys
- Client-side XSS and account compromise in browser apps

## Pro Tips

1. Test `constructor.prototype` when `__proto__` is blocked
2. Query string pollution is overlooked — fuzz nested bracket notation on all parameters
3. Admin import/export and “settings JSON” endpoints are high yield
4. Pair with `frameworks/express` patterns: merge after `express.json`
5. For NestJS, inspect DTO `plainToInstance` + manual `Object.assign` on partial bodies
6. Use distinctive pollution keys (`penthoundPP`) to detect blind inheritance
7. Check lockfile versions before deep gadget hunting — CVE PoCs save time

## Summary

Prototype pollution succeeds when user-controlled keys are merged onto ordinary objects without blocking `__proto__` and `constructor` paths. Every deep merge on attacker input is a candidate; prove impact via inherited properties affecting security-sensitive reads.
