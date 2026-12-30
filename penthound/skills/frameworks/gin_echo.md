---
name: gin_echo
description: Security testing playbook for Go web frameworks (Gin, Echo, Fiber, net/http) covering binding, authz, SSRF, and SQLi
---

# Go Web Frameworks (Gin / Echo / Fiber)

Security testing for Go HTTP services built on Gin, Echo, Fiber, Chi, or standard `net/http`. Go avoids many memory and templating pitfalls, so focus shifts to authorization gaps in middleware, struct-binding mass assignment, SSRF, SQL injection via raw queries, and request smuggling/path normalization quirks.

## Attack Surface

**Core**
- Routing: route groups, middleware chains, path params, wildcard routes
- Binding: `c.ShouldBindJSON`, `BindQuery`, `ShouldBind` into structs (tags `json`/`form`/`binding`)
- Auth middleware: JWT, session, API-key middlewares and their ordering/scoping
- Data: `database/sql`, GORM, sqlx, raw query building
- Templates: `html/template` (auto-escaped) vs `text/template` (NOT escaped)

## High-Value Targets

- Route groups where auth middleware is applied to some groups but not others
- Handlers binding request bodies into domain/DB structs (mass assignment)
- Outbound HTTP clients fetching user URLs (SSRF)
- `fmt.Sprintf`-built SQL or `db.Raw` with user input
- `text/template` rendering user data (XSS), `os/exec` with input

## Reconnaissance

```
GET /debug/pprof/          # pprof exposed (info/DoS) - should not be public
GET /metrics               # prometheus
GET /healthz /readyz
GET /swagger/index.html
```
- Headers: minimal by default; framework hints in error bodies
- Source-aware: grep `ShouldBind`, `BindJSON`, `gin.Default()` (Logger+Recovery), `text/template`, `db.Raw`, `fmt.Sprintf("SELECT`, `http.Get(`, `exec.Command`, middleware registration order

## Key Vulnerabilities

### Authorization / Middleware Gaps

- Auth middleware attached per-group; a route registered outside the protected group is open
- Middleware ordering: handler runs before auth check returns/aborts (missing `c.Abort()`)
- Public route prefixes accidentally matching sensitive paths (wildcards)
- IDOR: path/query IDs used without ownership checks (load skill `idor`)
- Function-level authz: admin endpoints reachable by normal users (load skill `broken_function_level_authorization`)

### Mass Assignment (Struct Binding)

- Binding request JSON directly into a model with fields like `IsAdmin`, `Role`, `OwnerID`
- Missing field allowlists / using domain structs instead of DTOs
- GORM `Updates(struct)` / `Save` writing attacker-controlled fields
- Test injecting privileged JSON fields

### SQL Injection

- `fmt.Sprintf`/string concatenation into queries; `db.Raw(...)`, `db.Exec(...)` with input
- GORM raw conditions and `Where("col = " + input)`
- Dynamic `ORDER BY`/column names from input (load skill `sql_injection`)

### SSRF

- `http.Get`/custom clients fetching user-supplied URLs (webhooks, importers, previews)
- No allowlist / redirect following → cloud metadata access (load skill `ssrf`)

### Injection & Templating

- `text/template` (not `html/template`) rendering user input → XSS (load skill `xss`)
- `exec.Command("sh", "-c", input)` → command injection (load skill `command_injection`)
- Path traversal in file servers / `filepath.Join` with input (load skill `path_traversal_lfi_rfi`)

### Deserialization & Parsing

- `encoding/gob`, YAML, or third-party deserializers on untrusted data
- XML parsing without entity controls (XXE; load skill `xxe`)

### Info Disclosure / DoS

- `gin.Default()` Recovery may leak stack in custom configs; pprof exposed publicly
- Unbounded request body / JSON depth → resource exhaustion
- Verbose error messages

## Bypass Techniques

- Path normalization differences (`..`, `%2e`, trailing slash, double slash) vs route matching
- HTTP method/case quirks; wildcard route precedence
- Content-type switching for binding differences (JSON vs form vs query)
- Smuggling when behind a proxy with differing parsing (load skill `http_request_smuggling`)

## Testing Methodology

1. **Recon** - Detect framework, exposed pprof/metrics, swagger
2. **Authz mapping** - Enumerate route groups/middleware; find routes outside protected groups; test `c.Abort()` behavior
3. **Mass assignment** - Inject privileged fields into bound structs / GORM updates
4. **SQLi** - Probe raw query and dynamic ORDER BY sinks
5. **SSRF** - Test URL-fetching features for internal/metadata access
6. **Injection** - text/template XSS, command, path traversal
7. **DoS/disclosure** - Body limits, pprof exposure, error verbosity

## Validation

1. Authz: show an endpoint reachable without/with wrong privileges
2. Mass assignment: privileged field persists in later read
3. SSRF/SQLi: OAST/time/error proof tied to the parameter
4. Document routes, middleware order, and exact requests

## False Positives

- Routes correctly inside auth-protected groups returning 401/403
- DTOs with explicit fields / GORM `Select`-restricted updates
- Parameterized queries (`?`/`$1` placeholders, GORM with args)
- `html/template` auto-escaping output (not XSS)
- pprof/metrics bound to localhost or behind auth

## Impact

- Unauthorized access and privilege escalation via middleware gaps
- Cross-user data exposure via IDOR and mass assignment
- SSRF to cloud metadata; SQLi to the database; command injection to the host

## Pro Tips

1. The top Go bug is auth-middleware scoping — find routes registered outside protected groups
2. Missing `c.Abort()` after a failed auth check lets the handler run anyway
3. Bind to DTOs, not domain/DB structs — struct binding is the Go mass-assignment vector
4. `text/template` vs `html/template` matters: only the latter auto-escapes
5. Dynamic `ORDER BY`/column names are a common SQLi sink even with placeholders elsewhere
6. URL-fetching handlers need allowlists; default Go clients follow redirects
7. In white-box, grep middleware registration, `ShouldBind`, `db.Raw`, `http.Get`, `exec.Command`

## Summary

Go frameworks remove many classic web vulns but concentrate risk in middleware authorization scoping, struct-binding mass assignment, SSRF, and raw SQL. Verify every route is covered by auth (and that checks abort), bind to DTOs, parameterize queries, and allowlist outbound requests.
