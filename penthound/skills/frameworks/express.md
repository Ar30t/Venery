---
name: express
description: Security testing playbook for Express.js applications covering middleware order, prototype pollution, body parsing, and session/JWT gaps
---

# Express.js

Security testing for Express.js and common middleware stacks (body-parser, express-session, passport, helmet, cors). Focus on middleware ordering, prototype pollution via JSON parsing, authorization gaps across routers, and NoSQL injection with MongoDB.

## Attack Surface

**Core Components**
- Middleware chain: order matters — auth, parsing, validation, error handlers run sequentially
- Routers: `express.Router()`, mounted sub-apps, `app.use('/api', router)` prefix isolation
- Route handlers: `app.get/post/put/patch/delete/all/use`, parameterized routes (`:id`)
- Error-handling middleware: four-argument `(err, req, res, next)` handlers may leak stack traces

**Body Parsing**
- `express.json()`, `express.urlencoded()`, `express.raw()`, `express.text()`
- Legacy `body-parser` as standalone middleware
- `multer` / `busboy` for multipart uploads
- JSON parser `strict` mode and prototype pollution via `__proto__`, `constructor.prototype`

**Auth & Sessions**
- `express-session` with MemoryStore, Redis, MongoDB stores
- `passport.js` strategies: local, JWT, OAuth2, SAML
- Custom middleware: `(req, res, next)` token checks, API keys in headers
- `cookie-parser`, signed/unsigned cookies

**Security Middleware**
- `helmet` (CSP, HSTS, X-Frame-Options, etc.)
- `cors` package configuration
- `express-rate-limit`, `rate-limiter-flexible`
- `csurf` (deprecated but still deployed)

**Data Layer**
- Mongoose/MongoDB: operator injection, `$where`, `$regex`
- Sequelize/TypeORM/Prisma with Node.js
- Raw queries and template string SQL

**Real-Time**
- Socket.io, ws library — often mounted alongside HTTP with separate auth
- Server-Sent Events (SSE) endpoints

## High-Value Targets

- Auth endpoints: `/login`, `/register`, `/auth/*`, `/api/auth/*`, token refresh
- File upload routes using `multer`
- Admin routers mounted at `/admin`, `/internal`, `/manage`
- Webhook receivers and SSRF-prone URL fetchers (preview, import, avatar)
- GraphQL endpoints (`express-graphql`, Apollo Server mounted on Express)
- Static file serving: `express.static()`, especially `/uploads`, `/public`
- Health/metrics/debug: `/health`, `/metrics`, `/debug`, `/status`
- Socket.io namespaces and event handlers

## Reconnaissance

**Route Discovery**
```javascript
// If error handler or 404 leaks registered routes (uncommon but check stack traces)
// Source-aware: grep for app.(get|post|use|all) and router.* in cloned repos
```

**Fingerprinting**
```
X-Powered-By: Express          # may be disabled by helmet
Set-Cookie: connect.sid=       # express-session
GET /api
GET /api-docs
GET /swagger.json
GET /openapi.json
GET /graphql
```

**Client Bundle Mining**
- Search frontend bundles for API paths, hardcoded tokens, `NEXT_PUBLIC_*`-style env leaks
- Mobile app decompilation for API base URLs and auth header patterns

**Source-Aware Mapping (white-box)**

Search cloned repos for:
- Middleware registration order in `app.js`/`server.js`/`index.js`
- Routes registered before vs after auth middleware
- `app.use(cors(...))` global config vs per-router
- `express.json()` options: `{ strict: false }` enables `__proto__` pollution vectors
- `router.use` without auth on nested routers
- `mongoose.model`, `$where`, `findOne(req.body)` patterns

## Key Vulnerabilities

### Middleware Order & Bypass

**Auth After Parser**
- Body parsed before auth middleware: large payload DoS, parser differential attacks reach handlers
- Routes registered before `app.use(authMiddleware)` are unprotected
- Mounted routers with their own middleware stack missing global auth

**Path Normalization**
```
/api/users
/api/users/
/api//users
/api/./users
/api/users%2f../admin
/%61pi/users          # URL-encoded path segments
```
Express/path-to-regexp may normalize differently than reverse proxies or `express.static`.

**Method Override**
- `_method=DELETE` in POST bodies if `method-override` middleware is used
- Access control checking GET but allowing overridden DELETE/PUT

### Prototype Pollution

**JSON Body Pollution**
```json
{"__proto__": {"isAdmin": true}}
{"constructor": {"prototype": {"role": "admin"}}}
```

Test when:
- `express.json({ strict: false })` or older body-parser versions
- Merge utilities: `lodash.merge`, `deepmerge`, `extend` on `req.body`
- Template engines or config objects inheriting polluted prototypes

**Validation Bypass**
- Polluted properties affecting `Object.prototype` used in authorization checks:
  ```javascript
  if (user.isAdmin) { /* bypass if isAdmin injected on prototype */ }
  ```

### Authentication & Authorization

**JWT Middleware Gaps**
- `jwt.verify` without algorithm pinning (`alg: none`, RS256/HS256 confusion)
- Token in query string logged by proxies and analytics
- Middleware checks token presence but not claims (role, tenant, expiry)
- Different routers using different JWT secrets or verification options

**Session Weaknesses**
- `express-session` with default MemoryStore in production (session fixation, no persistence)
- Weak or default `secret` in session config
- Missing `secure`, `httpOnly`, `sameSite` cookie flags
- Session not regenerated on login (fixation)

**Passport Pitfalls**
- OAuth callbacks without state validation
- `deserializeUser` fetching user without re-checking account status (disabled/banned users)
- Strategy scope not enforced on token refresh

**API Key Middleware**
- Keys compared with timing-unsafe `==`
- Keys accepted in query params and logged
- Single shared API key for all tenants/users

### NoSQL Injection (MongoDB/Mongoose)

**Operator Injection**
```json
{"username": {"$gt": ""}, "password": {"$gt": ""}}
{"username": "admin", "password": {"$ne": ""}}
```

**Query Injection via req.body**
```javascript
// Vulnerable: User.findOne(req.body)
// Vulnerable: User.find({ email: req.query.email })
```

Test `$where`, `$regex`, `$exists`, `$nin` in login, search, filter endpoints.

### Input Handling & Mass Assignment

**Object Assignment**
```javascript
// Vulnerable: Object.assign(user, req.body) or { ...user, ...req.body }
```
Inject: `role`, `isAdmin`, `permissions`, `verified`, `plan`, `balance`, `ownerId`.

**Type Confusion**
- String `"true"` vs boolean in permission checks
- Array vs string for role fields: `role[]=admin`
- Empty string / null bypassing validation

### CORS & CSRF

**CORS Misconfiguration**
```javascript
cors({ origin: true, credentials: true })  // reflects any origin
cors({ origin: '*' }) with credentials     // invalid but misconfigured variants exist
```
Test preflight vs actual request, subdomain wildcards in origin callbacks.

**CSRF on Cookie Auth**
- `csurf` not applied to API routes using session cookies
- SPA with credentials but no CSRF token on state-changing requests
- SameSite=None cookies without Secure

### Server-Side Vulnerabilities

**SSRF**
- `axios`, `node-fetch`, `request` (legacy) fetching user-supplied URLs
- Image/PDF preview pipelines, webhook testers, import jobs
- Redirect following to internal/metadata endpoints (see ssrf skill)

**Path Traversal**
- `res.sendFile`, `fs.readFile` with user-controlled paths
- `express.static` with symlink following
- Directory listing on upload folders

**SSTI / Injection**
- `ejs`, `pug`, `handlebars` with user input in templates
- `eval`, `Function`, `vm.runInNewContext` on dynamic code
- `child_process.exec` with user input

**File Upload (multer)**
- Missing file type validation (MIME vs extension)
- Path traversal in `filename` callback
- Files served as static content enabling XSS (upload `.html`, `.svg`)

### Socket.io / WebSocket

- Missing authentication on connection or namespace join
- Room IDOR: join other users' rooms by guessing IDs
- Auth at handshake only; privileged events lack per-message checks
- CORS/origin not validated on WebSocket upgrade

## Bypass Techniques

- Content-type switching: JSON vs urlencoded vs multipart hitting different parsers/validators
- Duplicate parameters: `role=user&role=admin` (first vs last wins depends on parser)
- Array notation: `permissions[]=read&permissions[]=admin`
- Case variations in header names for custom auth middleware
- Route parameter pollution: `/users/:id` vs `/users/:id/profile` auth inheritance gaps
- Rate limit bypass via `X-Forwarded-For` spoofing if middleware trusts headers without network boundary

## Testing Methodology

1. **Map middleware order** - Identify registration sequence: parsers → auth → routes → error handlers
2. **Enumerate routes** - Source-aware grep or fuzz common API prefixes (`/api`, `/v1`, `/internal`)
3. **Auth matrix** - Test each route as anonymous, user, admin; include Socket.io events
4. **Prototype pollution** - Send `__proto__` and `constructor.prototype` payloads on JSON endpoints
5. **NoSQL injection** - MongoDB operators on auth, search, filter parameters
6. **Mass assignment** - Inject privilege/ownership fields on register, profile, admin update endpoints
7. **Path variants** - Trailing slashes, encoding, case, method override on protected routes
8. **Cross-router parity** - Compare auth on mounted sub-routers vs main app

## Validation Requirements

- Side-by-side requests showing unauthorized access (cross-user, cross-tenant, role escalation)
- Prototype pollution: demonstrate polluted property affecting authorization or application behavior
- NoSQL injection: login or data access bypass with operator payload (not just error-based)
- Middleware bypass: protected route accessible due to ordering, path normalization, or method override
- Mass assignment: injected field persists in subsequent authenticated GET
- Socket.io: join/subscribe to another user's room or receive their events

## False Positives

- Helmet blocking inline scripts (expected CSP behavior, not a vulnerability)
- Rate limit 429 responses indicating working throttling
- CORS blocking cross-origin requests from untrusted origins (working as intended)
- MongoDB injection payload returning same error as invalid credentials without access granted
- `X-Powered-By` header absent (helmet disabled it — not evidence of security)

## Pro Tips

1. Middleware order is everything — draw the chain before testing; routes above auth are unprotected
2. Check for `app.use('/api', router)` where router routes were registered before router-level auth
3. Prototype pollution often affects apps using `lodash.merge` on `req.body` — test even with `strict: true` if merge happens after parse
4. Mongoose `findOne(req.body)` on login is still common — always test operator injection
5. Socket.io frequently skips the same auth middleware as Express HTTP routes
6. `express.static` on upload directories serves HTML/SVG with full origin execution — test XSS via upload
7. Compare error responses: verbose stack traces in development vs production indicate environment leaks
