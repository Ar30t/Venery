---
name: mongodb
description: MongoDB security testing for unauthenticated exposure, NoSQL injection, operator abuse, and aggregation/$where risks
---

# MongoDB

Security testing for MongoDB and applications backed by it. Focus on unauthenticated/internet-exposed instances, NoSQL injection through operator abuse, `$where`/`mapReduce` JavaScript execution, and authorization gaps where queries trust client-supplied operators or fields. For app-layer injection technique depth, load skill `nosql_injection`.

## Attack Surface

**Database Layer**
- Default port 27017 (and 27018/27019 for shards/config), HTTP status interface (legacy 28017)
- Authentication state (`--auth`/SCRAM), role-based access control, network binding
- Atlas/managed vs self-hosted; connection strings (`mongodb://`, `mongodb+srv://`)

**Application Layer**
- Query builders accepting raw filter objects (Mongoose, native driver)
- Operators in user input: `$ne`, `$gt`, `$regex`, `$where`, `$in`, `$or`, `$expr`
- Aggregation pipelines, `$lookup`, `$where`, `mapReduce`

## High-Value Targets

- Internet-exposed instances without auth (mass-pwned class of bug)
- Login/search endpoints building filters from JSON bodies
- `$where`/`mapReduce` enabling server-side JS
- Connection strings leaked in client bundles, env, or repos

## Reconnaissance

```
# Network exposure
nmap -p 27017,27018,27019,28017 --script mongodb-info <target>
# Direct connect (if reachable)
mongosh "mongodb://<target>:27017"   # show dbs; show collections (if unauth)
```
- Look for `mongodb://`/`mongodb+srv://` strings in JS bundles, source maps, env files
- App indicators: BSON/ObjectId in responses, Mongoose error messages
- Source-aware: grep `find(`, `findOne(`, `$where`, `req.body` passed directly as filter, `JSON.parse` into queries

## Key Vulnerabilities

### Unauthenticated / Misconfigured Exposure

- `--auth` disabled or bound to `0.0.0.0` without firewall → full DB read/write/delete
- Default/weak admin credentials; overly broad roles (`dbOwner`, `root`)
- Backup/snapshot exposure; ransom-note databases indicate prior compromise

### NoSQL Injection (Operator Abuse)

- Auth bypass: `{"username":"admin","password":{"$ne":null}}` or `{"$gt":""}`
- Login as anyone: `{"username":{"$gt":""},"password":{"$gt":""}}`
- Data extraction via `$regex` blind oracle: `{"password":{"$regex":"^a"}}`
- `$in`/`$or` to widen result sets; operator injection in query params (`?user[$ne]=`)
- Load skill `nosql_injection` for full payloads

### Server-Side JavaScript Execution

- `$where: "this.x == userInput"` → JS injection (`'; return true; var x='`)
- `mapReduce`/`$accumulator`/`$function` (aggregation) executing JS
- DoS via expensive `$where` / unindexed regex scans

### Authorization & Mass Assignment

- Queries trusting client-supplied filter fields → IDOR (load skill `idor`)
- `update`/`$set` from raw body enabling privileged-field writes (load skill `mass_assignment`)
- Tenant isolation gaps when `tenantId` comes from input, not session

### Information Disclosure

- Verbose Mongoose/driver errors revealing schema, operators, server version
- Aggregation `$lookup` joining collections the user shouldn't see

## Testing Methodology

1. **Network probe** - Scan Mongo ports; attempt unauthenticated connection
2. **Credential check** - Default/weak creds; enumerate roles if connected
3. **Operator injection** - Inject `$ne`/`$gt`/`$regex` via JSON and bracketed query params
4. **Auth bypass** - Operator payloads on login/lookup endpoints
5. **Blind extraction** - `$regex` oracle char-by-char
6. **JS execution** - `$where`/aggregation JS where reachable
7. **Authz/mass assignment** - Client-supplied filter/update fields, tenant scoping

## Validation

1. For exposure, list databases/collections accessible without auth (read-only proof)
2. For injection, show operator-based auth bypass or data extraction reproducibly
3. For `$where`, demonstrate JS evaluation tied to input
4. Document connection details, endpoint, and exact payloads

## False Positives

- Auth enabled with least-privilege roles and network restrictions
- Drivers/ODMs that cast inputs to expected types (string), neutralizing operators
- `$where` disabled server-side (`javascriptEnabled: false`)
- Parameterized/typed queries (`{username: String(req.body.username)}`)
- Errors that are generic and reveal nothing exploitable

## Impact

- Full data exposure/manipulation on unauthenticated instances
- Authentication bypass and account takeover via operator injection
- RCE-adjacent JS execution and DoS via `$where`
- Cross-user/tenant data access via IDOR/mass assignment

## Pro Tips

1. Always check network exposure first — open, unauthenticated Mongo is still common
2. `{"$ne":null}`/`{"$gt":""}` on login is the canonical NoSQLi auth bypass
3. Bracketed query params (`user[$ne]=`) inject operators via querystring parsers
4. `$regex` is a reliable blind extraction oracle
5. Cast inputs to expected types server-side to kill operator injection (the fix to recommend)
6. `$where`/`mapReduce`/`$function` are JS execution and DoS vectors — verify they're disabled
7. Pair with `nosql_injection` for payload depth and `idor`/`mass_assignment` for authz

## Summary

MongoDB risk spans infrastructure (unauthenticated exposure) and application logic (operator-driven NoSQL injection and JS execution). Enforce authentication and least-privilege roles, restrict network access, cast/validate inputs to expected types, and disable server-side JavaScript.
