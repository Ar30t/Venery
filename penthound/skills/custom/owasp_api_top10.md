---
name: owasp-api-top10
description: OWASP API Security Top 10 checklist mapped to Penthound vulnerability skills for structured API-first assessments
---

# OWASP API Security Top 10

Structured checklist for API-heavy targets (REST, GraphQL, gRPC). Each item maps to dedicated Penthound skills — load the linked skill for methodology, payloads, and validation criteria.

Use this skill to plan coverage; delegate deep testing to the mapped vulnerability/protocol skills.

## API1:2023 Broken Object Level Authorization (BOLA)

**Test:** Swap object IDs in paths, query params, JSON bodies, and batch requests across user accounts.

**Load skills:** `idor`, `broken_function_level_authorization`

**Quick checks:**
- `/api/users/{id}`, `/orders/{id}`, `/accounts/{id}` with foreign IDs
- GraphQL node IDs and nested resolvers
- gRPC message ID fields (load `grpc`)

## API2:2023 Broken Authentication

**Test:** Weak login, token leakage, missing logout, credential stuffing protections, API keys in URLs.

**Load skills:** `authentication_jwt`, `session_management`, `mfa_bypass`, `oauth_oidc`

**Quick checks:**
- JWT alg none/HS256 confusion, missing exp/aud validation
- Refresh token rotation and reuse
- API keys in query strings and Referer leaks

## API3:2023 Broken Object Property Level Authorization

**Test:** Mass assignment, excessive response fields, hidden admin properties writable or readable.

**Load skills:** `mass_assignment`, `information_disclosure`

**Quick checks:**
- PATCH user with `role`, `isAdmin`, `balance`, `kycLevel`
- Response schema leaks internal fields (`passwordHash`, `internalNotes`)

## API4:2023 Unrestricted Resource Consumption

**Test:** Rate limits, pagination abuse, expensive queries, file generation, bulk endpoints.

**Load skills:** `api_rate_limit_bypass`, `graphql` (batching/deep nesting)

**Quick checks:**
- Missing rate limits on OTP, login, export, search
- GraphQL alias batching and circular query depth
- Large page size: `?limit=999999`

## API5:2023 Broken Function Level Authorization

**Test:** Admin-only routes callable with low-privilege tokens; HTTP method tampering.

**Load skills:** `broken_function_level_authorization`, `idor`

**Quick checks:**
- `/admin/*`, `/internal/*`, debug routes in OpenAPI
- POST vs GET method override on privileged actions
- GraphQL mutations hidden from UI but callable

## API6:2023 Unrestricted Access to Sensitive Business Flows

**Test:** Abuse workflows without rate limits — purchases, transfers, votes, reservations.

**Load skills:** `business_logic`, `fintech_logic`, `race_conditions`

**Quick checks:**
- Skip KYC/verification steps via direct API
- Negative amounts, currency confusion, promo stacking
- Parallel requests on balance-changing operations

## API7:2023 Server Side Request Forgery

**Test:** URL fetchers, webhooks, PDF/image renderers, import-from-URL features.

**Load skills:** `ssrf`, `cloud/aws`, `cloud/gcp`, `cloud/azure`

**Quick checks:**
- Cloud metadata with required headers
- Internal service port scan via response timing/errors

## API8:2023 Security Misconfiguration

**Test:** CORS, verbose errors, default credentials, unnecessary HTTP methods, debug endpoints.

**Load skills:** `cors_misconfiguration`, `information_disclosure`, `header_injection`

**Quick checks:**
- `Access-Control-Allow-Origin: *` with credentials
- Stack traces in JSON errors
- OpenAPI/GraphQL introspection in production

## API9:2023 Improper Inventory Management

**Test:** Shadow APIs, deprecated versions, staging endpoints, mobile-only routes.

**Load skills:** `passive_osint`, `graphql`, `grpc`

**Quick checks:**
- `/v1/` vs `/v2/` vs `/internal/v1/`
- Old mobile app API versions still live without patches
- Server reflection and `/swagger.json` variants

## API10:2023 Unsafe Consumption of APIs

**Test:** Third-party API responses trusted without validation; SSRF via webhook callbacks; supply chain.

**Load skills:** `ssrf`, `stripe_webhooks`, `oauth_oidc`

**Quick checks:**
- OAuth profile email trusted without verification flag
- Payment webhook handlers accepting forged events
- XML/JSON from third parties deserialized unsafely

## Recommended Workflow

1. **Inventory** — OpenAPI, GraphQL schema, traffic, mobile app, source routes.
2. **Role matrix** — user, premium, admin, unauthenticated for every endpoint.
3. **Walk API1–API10** — load mapped skills per finding class; max 5 skills per sub-agent.
4. **Chain** — BOLA + mass assignment + logic flaw for maximum impact narrative.
5. **Report** — map each finding to OWASP API category for stakeholder clarity.

## Framework-Specific Passes

After generic API10 coverage, load stack skills when detected:
- Java: `spring_boot`
- PHP: `laravel`
- Python: `fastapi`, `django`
- Node: `express`, `nextjs`, `nestjs`

## Related Skills

- `owasp_api_top10` orchestrates; does not replace deep vuln skills
- `deep` scan mode — exhaustive phase references this checklist for API targets
