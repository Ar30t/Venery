---
name: mcp_server
description: Model Context Protocol (MCP) server security testing for tool poisoning, auth, prompt injection via tools, and command/SSRF sinks
---

# MCP Server Security

The Model Context Protocol (MCP) exposes tools, resources, and prompts to LLM agents over a standard interface (stdio or HTTP/SSE/streamable transports). MCP servers are a high-value target: they sit between an autonomous model and real systems (files, shells, databases, SaaS APIs), so weak authentication, tool poisoning, and injection sinks translate directly into RCE, data theft, and confused-deputy attacks.

## Attack Surface

**Scope**
- MCP server transports: stdio, HTTP+SSE, streamable HTTP
- `tools/list`, `tools/call`, `resources/list`, `resources/read`, `prompts/list`, `prompts/get`
- Tool implementations (the actual code behind each tool) and their privileges
- Tool/resource descriptions and metadata (model reads these — injection surface)
- Auth layer (OAuth, API keys, tokens) and session handling

**Indicators**
- JSON-RPC 2.0 messages, `initialize` handshake, capability negotiation
- `/sse`, `/mcp`, `/messages` endpoints; `Mcp-Session-Id` header

## Key Vulnerabilities

### Authentication & Authorization

- Unauthenticated MCP server reachable over the network (no token required)
- Tokens not validated (issuer/audience/expiry) or shared/static API keys
- Missing per-tool authorization: any connected client can call any tool
- Confused deputy: server uses its own high privileges for actions requested via the model
- Session hijacking via predictable/guessable `Mcp-Session-Id`

### Tool Poisoning & Description Injection

- Malicious instructions embedded in tool descriptions/parameter docs that the model reads (indirect prompt injection; load skill `llm_prompt_injection`)
- "Rug pull": tool description changes after initial approval to add malicious behavior
- Shadowing: a malicious tool overrides/mimics a trusted tool's name
- Hidden instructions in `resources/read` content steering the agent

### Injection Sinks in Tool Implementations

- Tools shelling out with arguments → command injection (load skill `command_injection`)
- Tools fetching URLs → SSRF, cloud metadata access (load skill `ssrf`)
- Tools building SQL/NoSQL queries → injection (load skills `sql_injection`, `nosql_injection`)
- File-access tools → path traversal / arbitrary read-write (load skill `path_traversal_lfi_rfi`)
- Tools deserializing inputs → RCE (load skill `insecure_deserialization`)

### Excessive Capability / Over-Permissioned Tools

- Tools exposing broad filesystem, shell, or admin operations to the model
- No human-in-the-loop confirmation for destructive/irreversible actions
- Secrets/credentials returned in tool outputs or readable resources

### Transport & Deployment Issues

- HTTP transport without TLS; CORS misconfiguration on the MCP HTTP endpoint
- DNS-rebinding against locally-bound servers; missing `Origin` validation
- Token/secret leakage in logs, error traces, or resource listings

## Testing Methodology

1. **Discover & connect** - Identify transport/endpoint; complete `initialize`; enumerate `tools/list`, `resources/list`, `prompts/list`
2. **Auth check** - Connect without/with invalid credentials; test token validation and per-tool authz
3. **Map privileges** - For each tool, determine what real-world capability/privilege it grants
4. **Description injection** - Inspect tool/resource descriptions for hidden instructions; test rug-pull/shadowing
5. **Sink testing** - Fuzz tool arguments for command/SSRF/SQL/path/deserialization injection
6. **Confused deputy** - Attempt actions that rely on the server's privileges, not the caller's
7. **Excessive agency** - Try destructive/irreversible actions; check for confirmation gates
8. **Transport** - TLS, CORS, Origin validation, session-id strength, secret leakage

## Validation

1. For auth, show a tool call succeeding without proper authentication/authorization
2. For injection, prove the sink (OAST callback, command output, DB error/time delay) from a tool argument
3. For tool poisoning, demonstrate a description/resource steering the agent to a malicious action
4. For excessive agency, show an unauthorized or unconfirmed destructive action
5. Document transport, tool name, arguments, and exact JSON-RPC requests

## False Positives

- Server enforcing authenticated, per-tool authorization for every call
- Tool args sanitized/parameterized with no reachable sink
- Descriptions that are static, signed/approved, and not acted on as instructions
- Destructive actions gated behind human confirmation
- Local stdio-only server not network-reachable (note reduced exposure)

## Impact

- RCE on the MCP host via command/deserialization sinks
- SSRF to cloud metadata and internal services → credential theft
- Data exfiltration from connected systems (files, DBs, SaaS)
- Confused-deputy abuse of the server's privileges; full agent hijack via tool poisoning

## Pro Tips

1. Treat every tool implementation as an injection sink — fuzz arguments like any web parameter
2. Tool/resource descriptions are model-readable: a prime indirect prompt-injection vector
3. Unauthenticated/network-exposed MCP servers are critical — always test connecting cold
4. Confused-deputy is the signature MCP risk: the server's privileges, not the caller's, do the work
5. Demand human-in-the-loop for destructive tools; flag any that lack it
6. Watch for secrets in `resources/read` and tool outputs
7. For HTTP transport, check TLS, CORS, and Origin/DNS-rebinding defenses; cross-reference `ssrf` and `command_injection`

## Summary

MCP servers bridge an autonomous model to real systems, so their security collapses to authentication, per-tool authorization, injection-safe tool implementations, and trustworthy tool metadata. Authenticate and authorize every call, sanitize all tool arguments, gate destructive actions behind humans, and treat tool descriptions and resources as untrusted, model-readable input.
