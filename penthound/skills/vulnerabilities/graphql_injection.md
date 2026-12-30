---
name: graphql_injection
description: GraphQL injection and abuse testing for introspection, batching, depth/alias DoS, IDOR, and resolver injection
---

# GraphQL Injection & Abuse

GraphQL injection covers attacks unique to the query layer: leveraging introspection, abusing aliases/batching for brute force and DoS, exploiting overfetch and weak per-resolver authorization, and passing injection payloads through arguments into downstream SQL/NoSQL/OS sinks. This focuses on the injection and abuse angle; for endpoint-level protocol detail load skill `graphql`.

## Attack Surface

**Scope**
- `/graphql`, `/api/graphql`, `/v1/graphql`, `/graphql/v1`, `/query`, `/gql`
- Apollo, Hasura, GraphQL Yoga, Relay, AWS AppSync, graphql-php/java/ruby servers
- Queries, mutations, subscriptions, and persisted queries

**Indicators**
- GET/POST with `query`/`variables`, `__typename` in responses, `application/graphql` content type
- GraphiQL/Playground/Voyager exposed

## Key Vulnerabilities

### Introspection Leakage

- Full schema dump via `__schema`/`__type` introspection
- Reveals hidden types, deprecated/internal fields, admin mutations
- Even when GraphiQL is disabled, introspection POST may still work

### Authorization & IDOR via Fields

- Per-field/per-resolver auth gaps: a nested field returns data the parent gated
- IDOR through node IDs / object args (`user(id: "...")`) without ownership checks
- Overfetch: traverse relations to reach data the top-level query hid
- Mutation authorization weaker than query authorization

### Batching & Alias Abuse

- Alias-based brute force: many aliased copies of a login/OTP field in one request bypass per-request rate limits
- Array/JSON batching: multiple operations per HTTP request to multiply attempts
- Use for credential stuffing, OTP brute force, coupon enumeration

### Denial of Service

- Deeply nested queries (cyclic relations) explode resolver count
- Field duplication/aliases to inflate work
- Expensive list args (huge `first:`/`limit:`) without cost limits

### Argument Injection to Sinks

- Filter/search arguments concatenated into SQL/NoSQL → SQLi/NoSQLi (load skills `sql_injection`, `nosql_injection`)
- Args passed to OS commands or templates → command injection / SSTI
- Raw filter objects (Hasura `where`) enabling unintended predicates

### Mutation & Mass Assignment

- Input objects accepting privileged fields (`role`, `isAdmin`, `ownerId`) (load skill `mass_assignment`)
- File upload mutations with weak validation (load skill `insecure_file_uploads`)

## Bypass Techniques

- GET-based queries to dodge POST-only CSRF protections / WAF rules
- `application/x-www-form-urlencoded` or `application/graphql` body to bypass JSON-only filters
- Field aliasing to evade name-based WAF signatures
- Persisted-query bypass: send raw query when only hashed queries are expected
- Introspection via fragments when direct `__schema` is filtered

## Testing Methodology

1. **Discover endpoint** - Probe common paths; detect via `__typename`
2. **Introspect** - Attempt full schema dump; enumerate sensitive types/mutations
3. **Authorization matrix** - Test each field/mutation across roles; traverse nested relations
4. **IDOR** - Swap node IDs / object args across users
5. **Batching/alias** - Brute force protected operations via aliases and batch arrays
6. **DoS probes** - Controlled depth/alias/cost tests (avoid real outages)
7. **Injection** - Push SQLi/NoSQLi/command/SSTI payloads through arguments to downstream sinks
8. **Mutations** - Mass assignment and privilege fields in input types

## Validation

1. For authz/IDOR, show cross-user data via a specific query with role context documented
2. For batching, demonstrate rate-limit bypass (e.g., many login attempts in one request)
3. For injection, prove the downstream sink (DB error, OAST, time delay) tied to a GraphQL arg
4. For DoS, show controlled super-linear cost growth without taking the service down

## False Positives

- Introspection disabled and field-level auth enforced consistently
- Query cost/depth limits and per-resolver rate limiting in place
- Errors that are validation messages, not data leakage or injection
- Apparent overfetch returning only authorized data
- Batching disabled or rate-limited per operation, not per request

## Impact

- Schema and data disclosure; cross-user/tenant access via IDOR
- Auth/OTP brute force through alias/batch amplification
- SQLi/NoSQLi/command/SSTI reaching backend stores and hosts
- Denial of service via query complexity

## Pro Tips

1. Always try introspection by POST even when GraphiQL appears disabled
2. Alias and batch abuse is the signature GraphQL way to defeat rate limits
3. Field-level authorization is frequently weaker than top-level — traverse relations
4. Treat every argument as an injection vector into the downstream store
5. GET-based queries often slip past CSRF/WAF controls
6. Persisted-query setups may still accept raw queries — test both
7. For DoS, prove the cost curve with bounded depth; don't cause real outages

## Summary

GraphQL concentrates many classes of bug behind one endpoint: schema exposure, per-resolver authorization gaps, alias/batch amplification, and argument-driven injection. Enforce field-level authorization, disable introspection in production, apply cost/depth and per-operation rate limits, and sanitize arguments before they reach backend sinks.
