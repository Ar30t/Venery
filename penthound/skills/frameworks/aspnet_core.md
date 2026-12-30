---
name: aspnet_core
description: Security testing playbook for ASP.NET Core and .NET covering model binding, ViewState/deserialization, auth, and Razor
---

# ASP.NET Core / .NET

Security testing for ASP.NET Core (MVC, Razor Pages, Web API, minimal APIs) and classic ASP.NET. Focus on over-posting/model-binding mass assignment, insecure deserialization (ViewState/BinaryFormatter/Json.NET TypeNameHandling), authorization attribute gaps, and Razor/SSTI and injection sinks.

## Attack Surface

**Core**
- Routing: attribute routing, conventional routes, minimal API endpoints
- Model binding: `[FromBody]`, `[FromQuery]`, `[Bind]`, automatic binding to entities
- Authorization: `[Authorize]`, policies, roles, `[AllowAnonymous]`
- Views: Razor (`.cshtml`), `@Html.Raw`, tag helpers
- Middleware pipeline ordering (auth before endpoints)

**Classic ASP.NET**
- ViewState (`__VIEWSTATE`), machineKey, `EnableViewStateMac`
- `.asmx`/WCF, web.config exposure

## High-Value Targets

- Endpoints binding directly to EF entities (over-posting)
- `__VIEWSTATE` without MAC or with a leaked machineKey (RCE)
- Json.NET with `TypeNameHandling != None` or `BinaryFormatter` usage
- Razor `@Html.Raw` with user input; templating from input (SSTI)
- Admin/API endpoints missing `[Authorize]`

## Reconnaissance

```
GET /swagger /swagger/v1/swagger.json
GET /health /metrics
GET /.env /appsettings.json /web.config       # config exposure
GET /__VIEWSTATE pages (classic)
```
- Headers: `Server: Kestrel`, `X-Powered-By: ASP.NET`, `X-AspNet-Version`
- `.AspNetCore.Antiforgery`/`.AspNetCore.Cookies` cookies
- Detailed exception pages (`UseDeveloperExceptionPage` in prod)
- Source-aware: grep `[Bind`, `TypeNameHandling`, `BinaryFormatter`, `LosFormatter`, `@Html.Raw`, `FromSqlRaw`, `Process.Start`, `[Authorize]`/`[AllowAnonymous]`

## Key Vulnerabilities

### Mass Assignment / Over-Posting

- Action binds the full entity; attacker posts `IsAdmin`, `Role`, `Balance`, `UserId`
- Missing `[Bind(Include=...)]` or use of DTOs; `[BindNever]` not applied to sensitive props
- Minimal APIs binding to domain models directly
- Test injecting privileged properties on create/update

### Insecure Deserialization

- `BinaryFormatter`, `LosFormatter`, `ObjectStateFormatter`, `NetDataContractSerializer`, `SoapFormatter`
- Json.NET `TypeNameHandling.All/Auto/Objects` enabling `$type` gadget injection
- `JavaScriptSerializer` with `SimpleTypeResolver`
- ViewState (classic): forge `__VIEWSTATE` if MAC disabled or machineKey leaked (ysoserial.net) → RCE
- Load skill `insecure_deserialization`

### Authorization Gaps

- Action/controller missing `[Authorize]`; `[AllowAnonymous]` left on sensitive endpoints
- Policy/role checks inconsistent across endpoints
- Middleware order: auth registered after endpoints (auth not enforced)
- IDOR via route/query IDs without ownership checks (load skill `idor`)

### CSRF & CORS

- Antiforgery token not validated on state-changing MVC/Razor forms; `[ValidateAntiForgeryToken]` missing
- Web API/SPA flows without anti-CSRF where cookie auth is used
- CORS `AllowAnyOrigin` + `AllowCredentials` misconfig (load skill `cors_misconfiguration`)

### Injection & SSTI

- `FromSqlRaw`/`ExecuteSqlRaw` string interpolation → SQLi (load skill `sql_injection`)
- `Process.Start`/shell with user input (load skill `command_injection`)
- Razor `@Html.Raw(userInput)` → XSS (load skill `xss`)
- Runtime Razor compilation from user input → SSTI/RCE
- XXE in XML parsing (`XmlDocument`/`XmlReader` without secure settings; load skill `xxe`)

### Config & Info Disclosure

- `appsettings.json`/`web.config`/`.env` with connection strings, keys, machineKey
- Developer exception page / detailed errors in production
- Secrets in source maps or client bundles

## Bypass Techniques

- Case-insensitive routing and trailing-segment quirks
- Content-type switching (`[FromBody]` JSON vs form) for binding differences
- Property-name casing/aliases to reach unbound members
- HTTP verb tunneling / method override

## Testing Methodology

1. **Recon** - Swagger, headers, config exposure, error verbosity
2. **Over-posting** - Inject privileged properties on every bind-heavy endpoint
3. **Deserialization** - Identify ViewState/BinaryFormatter/Json.NET typing; attempt forgery (authorized)
4. **Authz** - Map `[Authorize]`/`[AllowAnonymous]`; test middleware order and per-endpoint enforcement
5. **CSRF/CORS** - Verify antiforgery and CORS policy
6. **Injection/SSTI** - SQLi via raw EF, command, Razor `Raw`, XXE
7. **Config** - Probe for exposed config/secrets and dev error pages

## Validation

1. Over-posting: injected property persists/visible in later read
2. Deserialization: demonstrate forged ViewState/`$type` payload impact (OAST/RCE proof, authorized)
3. Authz: cross-user/role access with context documented
4. Document machineKey/config exposure source and payloads

## False Positives

- DTOs with explicit property lists; `[BindNever]`/`[JsonIgnore]` on sensitive fields
- `TypeNameHandling.None` (default) and no `BinaryFormatter` usage
- ViewState with MAC enabled and strong machineKey (not leaked)
- `[Authorize]` enforced with correct middleware ordering (401/403)
- Parameterized EF (`FromSqlInterpolated` with params, LINQ)

## Impact

- RCE via ViewState/Json.NET/BinaryFormatter deserialization
- Privilege escalation via over-posting and authz gaps
- Data theft through SQLi, IDOR, and config exposure

## Pro Tips

1. Over-posting to EF entities is the .NET mass-assignment classic — always test `IsAdmin`/`Role`
2. `__VIEWSTATE` without MAC or with a leaked machineKey is reliable RCE (ysoserial.net)
3. `TypeNameHandling` in Json.NET is a deserialization red flag — look for `$type`
4. Check middleware order: auth must precede endpoint execution
5. `FromSqlRaw` with interpolation is the EF SQLi sink — prefer `FromSqlInterpolated`/params
6. Exposed `appsettings.json`/`web.config` often hands over connection strings and keys
7. In white-box, grep for `BinaryFormatter`, `TypeNameHandling`, `[Bind`, `@Html.Raw`, `FromSqlRaw`

## Summary

ASP.NET's automatic model binding and legacy serializers are the main footguns: over-posting grants privilege escalation and ViewState/Json.NET typing grant RCE. Bind to DTOs, ban dangerous serializers and untrusted `$type`, enforce `[Authorize]` with correct middleware order, and parameterize all queries.
