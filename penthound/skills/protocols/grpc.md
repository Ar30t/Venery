---
name: grpc
description: gRPC security testing covering server reflection, per-RPC authorization, metadata JWT propagation, IDOR across services, and gRPC-Web over HTTP/2
---

# gRPC

Security testing for gRPC APIs and gRPC-Web gateways. Focus on server reflection exposure, missing per-method authorization, metadata token handling, protobuf field confusion, and HTTP/2 smuggling at gateways. Pair with `idor`, `broken_function_level_authorization`, and `authentication_jwt`. Use `grpcurl` (pre-installed in sandbox) for reflection and RPC probing.

## Attack Surface

**Transports**
- Native gRPC over HTTP/2 (port 443/50051)
- gRPC-Web via Envoy, grpc-web proxy, or browser clients
- JSON transcoding / gRPC-Gateway REST mappings
- Connect-RPC and Twirp (Protobuf over HTTP)

**Authentication**
- Metadata headers: `authorization: Bearer <jwt>`, custom `x-api-key`, `x-user-id`
- mTLS at load balancer vs missing app-layer auth
- Per-service vs per-method interceptors

**Schema**
- `.proto` files in repos, server reflection, compiled descriptors in mobile apps
- Optional/required field confusion, enum out-of-range, type coercion in JSON transcoding
- Nested messages and repeated fields — batch IDOR

## Reconnaissance

**Discover endpoints**
```
# HTTP/2 prior knowledge — check common paths
https://target.tld/grpc.*
https://api.target.tld/package.Service/Method

# gRPC-Web (often POST with content-type application/grpc-web+proto)
POST /package.Service/Method
Content-Type: application/grpc-web+proto
```

**Server reflection (grpcurl)**
```bash
grpcurl -plaintext target.tld:443 list
grpcurl target.tld:443 list package.Service
grpcurl -H "authorization: Bearer TOKEN" target.tld:443 describe package.Service
```

**Source-aware**
- Search for `.proto`, `grpc.NewServer`, `@GrpcService`, `add_ServiceServicer_to_server`
- Map REST gateway routes in `grpc-gateway` annotations

## High-Value Vulnerabilities

### Missing Per-RPC Authorization

- Interceptor validates token presence but not scopes per method
- Internal methods exposed on same port as public API
- Admin RPCs reachable via reflection without role checks

Test every RPC with:
- No metadata
- User A token on User B resource IDs
- Expired/tampered JWT (see `authentication_jwt`)

### IDOR via Protobuf Fields

```
message GetOrderRequest { string order_id = 1; }
message GetOrderRequest { int64 user_id = 1; int64 order_id = 2; }
```

- Swap resource IDs in unary and streaming calls
- Batch RPCs returning multiple entities — partial leakage
- Streaming server responses leaking other users' events

### Metadata Trust

- Server trusts `x-user-id` or `x-tenant-id` metadata without binding to JWT `sub`
- Metadata visible in logs and forwarded to downstream services
- Duplicate/conflicting metadata keys — first-wins vs last-wins parser differences

### Reflection & Information Disclosure

- `grpc.reflection.v1.ServerReflection` enabled in production
- Full service/method/message schema disclosure aids targeted attacks
- Error messages leaking stack traces and internal service names

### gRPC-Web / Gateway Bypass

- REST mapping omits auth middleware present on native gRPC path
- Path normalization: `/Service/Method` vs `/service/method` auth drift
- HTTP/2 downgrade and request smuggling at Envoy/nginx (see `http_request_smuggling`)

## Methodology

1. Obtain schema via reflection, source `.proto`, or mobile descriptors.
2. List all services/methods; classify as public/authenticated/admin.
3. Build role matrix — test each RPC with tokens from different principals.
4. Fuzz ID fields, pagination tokens, and nested resource references.
5. Compare native gRPC vs gRPC-Web/REST gateway auth behavior.
6. Test streaming RPCs for cross-tenant event leakage and missing disconnect cleanup.

## Validation

- Auth bypass must invoke privileged RPC or access foreign resource with proof in response.
- IDOR requires data from another principal's scope.
- Reflection-only findings are informational unless combined with sensitive RPC access.

## Reporting

- Include service/method names, metadata headers used, and transport (native vs gRPC-Web).
- Attach minimal request/response excerpts (redact tokens).
- Recommend: disable reflection in prod, per-method RBAC interceptors, JWT claim binding.

## Related Skills

- `idor` — cross-user resource IDs in messages
- `broken_function_level_authorization` — method-level auth gaps
- `authentication_jwt` — token tampering in metadata
- `graphql` — similar batching/nesting abuse patterns
- `http_request_smuggling` — HTTP/2 front-end/back-end desync
