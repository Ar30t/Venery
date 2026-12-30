---
name: laravel
description: Security testing playbook for Laravel covering mass assignment, route model binding IDOR, debug/telescope exposure, Sanctum/Passport, and queue misconfigurations
---

# Laravel

Security testing for Laravel PHP applications. Focus on `$fillable`/`$guarded` mass assignment, implicit route model binding IDOR, debug mode and Telescope exposure, Sanctum/Passport token scoping, and unsafe query/raw SQL patterns. Pair with `mass_assignment`, `idor`, and `ssti` (Blade).

## Attack Surface

**Core Components**
- Routes: `routes/web.php`, `routes/api.php`, route groups, middleware stacks
- Middleware: `auth`, `auth:sanctum`, `can`, `verified`, `throttle`
- Controllers and Form Requests validation
- Eloquent ORM: models, relationships, scopes, `$hidden`, `$fillable`, `$guarded`
- Blade templates, `@php` blocks, `{!! unescaped !!}` output
- Policies and Gates for authorization
- Queues, Horizon, Jobs, Events/Listeners

**Auth**
- Laravel Sanctum (SPA + API tokens)
- Laravel Passport (OAuth2 server)
- Breeze/Jetstream/Fortify auth scaffolding
- Session cookies, `EncryptCookies`, `VerifyCsrfToken` exceptions

**Deployment**
- `.env` exposure, `APP_DEBUG=true` in production
- Laravel Telescope, Debugbar, Log Viewer
- Storage symlink `public/storage` misconfiguration
- Horizon dashboard at `/horizon`

## High-Value Targets

### Mass Assignment

```php
// Vulnerable patterns
protected $guarded = [];  // allows all fields
User::create($request->all());
$user->update($request->all());
```

Test injecting: `is_admin`, `role`, `balance`, `email_verified_at`, `password`, `plan_id`.

See `mass_assignment` skill for cross-framework patterns.

### Route Model Binding IDOR

```php
Route::get('/orders/{order}', ...);  // implicit binding
```

- Swap `{order}` ID across user accounts
- Test hash/UUID binding with predictable or enumerable IDs
- Custom binding in `RouteServiceProvider` skipping ownership checks
- API resources exposing nested relations without scoping

### Debug & Tooling Exposure

```
/_ignition/execute-solution   # CVE-2021-3129 (older versions) — check version
/telescope
/telescope/requests
/horizon
/_debugbar
/storage/logs/laravel.log
/.env
```

**Telescope** in production leaks requests, headers, tokens, SQL queries.

### Sanctum / Passport

- Sanctum SPA auth: ensure `EnsureFrontendRequestsAreStateful` and CORS origins are tight
- API tokens without ability scoping (`tokenCan`)
- Passport personal access tokens with excessive scopes
- OAuth clients with weak redirect URI validation

### SQL & Query Issues

```php
DB::select("SELECT * FROM users WHERE id = " . $id);  // raw concatenation
User::whereRaw($request->input('filter'));
```

- `orderBy` injection via column name parameter
- `where` with user-controlled operator

### Blade / SSTI

Blade compiles to PHP — RCE when attacker controls template source:
- `Blade::render($userInput)`
- `@php` blocks with user-influenced content
See `ssti` for Blade-specific paths.

### File & Storage

- `Storage::put` path traversal via filename
- Public disk exposing uploaded files
- Download endpoints without authorization on path parameter

## Reconnaissance

**Fingerprint**
```
Cookie: laravel_session=
X-Powered-By: PHP (not Laravel-specific)
GET /api/user  (Sanctum default)
GET /sanctum/csrf-cookie
```

**Source-aware**
```bash
grep -r "Route::" routes/
grep -r "guarded\|fillable" app/Models/
grep -r "withoutMiddleware\|middleware(" routes/
```

## Methodology

1. Map routes via `php artisan route:list` (source) or content discovery + `/api` fuzzing.
2. Build role matrix; test every API route with cross-user IDs (binding IDOR).
3. Fuzz mass-assignment fields on POST/PUT/PATCH user/profile endpoints.
4. Probe Telescope, Horizon, Ignition, `.env`, and log paths.
5. Review Sanctum/Passport token issuance and scope checks.
6. Test CSRF exemptions in `VerifyCsrfToken::$except` for state-changing JSON endpoints.

## Validation

- Mass assignment requires provable privilege or data change (e.g., `is_admin=1` persisted).
- IDOR requires access to another user's model via binding or direct ID.
- Debug/tooling requires demonstrated sensitive data exposure, not just 404 vs 403 diff alone.

## Reporting

- Include Laravel version, route name, model, and vulnerable assignment/binding pattern.
- Note whether API uses Sanctum, Passport, or session auth.
- Recommend: `$fillable` allowlists, policies on all actions, disable Telescope in prod, throttle API.

## Related Skills

- `mass_assignment` — generic patterns
- `idor` — cross-user object access
- `ssti` — Blade template injection
- `sql_injection` — raw query abuse
- `csrf` — `$except` middleware gaps
- `authentication_jwt` — Passport token validation
