---
name: symfony
description: Security testing playbook for Symfony (and Doctrine) covering profiler exposure, deserialization, voters, and Twig SSTI
---

# Symfony

Security testing for Symfony applications and APIs (API Platform). Focus on the web profiler/debug toolbar exposure, Twig SSTI, insecure deserialization, security voter/firewall gaps, and Doctrine query injection.

## Attack Surface

**Core**
- Routing: annotations/attributes, YAML/XML route configs
- Security: firewalls, access control (`security.yaml`), voters, authenticators
- Forms & serializer: `denormalize`, `PropertyAccess`, API Platform resources
- Templates: Twig (`render`, `createTemplate`), autoescape
- Doctrine ORM/DBAL: DQL, query builder, raw SQL

**Debug**
- Web profiler (`/_profiler`), debug toolbar, `APP_ENV=dev`, `APP_DEBUG=1`

## High-Value Targets

- `/_profiler` and `/_wdt` exposed in production (full request/DB/secret disclosure)
- Twig templates built from user input (`createTemplate`) → SSTI/RCE
- `unserialize()` / Symfony serializer with object denormalization
- API Platform endpoints with weak `security`/voter config
- File upload, import, admin (EasyAdmin) endpoints

## Reconnaissance

```
GET /_profiler            # profiler (dev) - high value
GET /_wdt                 # web debug toolbar
GET /_fragment            # fragment renderer (signed in prod)
GET /app_dev.php          # legacy dev front controller
GET /api  /api/docs       # API Platform
GET /.env                 # secrets if web-served
```
- Headers/cookies: `X-Debug-Token`, `X-Debug-Token-Link`, `PHPSESSID`, Symfony profiler links
- Source-aware: grep `createTemplate`, `unserialize`, `->getRepository(...)->createQuery`, `DBAL`, `#[Route`, `security.yaml`, `Voter`

## Key Vulnerabilities

### Profiler / Debug Exposure

- `/_profiler` exposes requests, DB queries, session, env vars, and sometimes secrets
- `APP_ENV=dev`/`APP_DEBUG=1` in production → verbose stack traces
- `/_fragment` unsigned (older configs) enabling internal fragment rendering/SSRF-like access
- `.env` served by webroot misconfiguration

### Twig SSTI

- `$twig->createTemplate($userInput)` or templates concatenating input
- Detection `{{7*7}}` → `49`
- Escalation: `{{ ['id'] | filter('system') }}`, `{{ app.request.server.all }}`, `{{ _self.env.registerUndefinedFilterCallback('system') }}{{ _self.env.getFilter('id') }}`
- `{{ app.token }}`/config leakage

### Insecure Deserialization

- `unserialize()` on cookies/inputs → PHP object injection / POP chains (load skill `insecure_deserialization`)
- Symfony Serializer denormalizing into objects with magic methods
- `phar://` deserialization via file operations

### Authorization (Firewalls & Voters)

- `security.yaml` `access_control` ordering gaps (first match wins; broad rules above specific)
- Missing `#[IsGranted]`/voter checks on controllers
- API Platform resources without `security`/`securityPostDenormalize`
- IDOR: entity fetched by ID without ownership voter (load skill `idor`)

### Injection

- DQL/DBAL with concatenated input (load skill `sql_injection`)
- `Process`/`exec` with user data (load skill `command_injection`)
- Twig `|raw` filter on user input → XSS (load skill `xss`)
- XXE in XML deserialization (load skill `xxe`)

### Mass Assignment

- Serializer denormalization without `groups`/allowlist exposing privileged fields
- Form types binding sensitive properties (load skill `mass_assignment`)

## Bypass Techniques

- Locale/format route suffixes changing serializer/renderer
- Access-control rule ordering exploitation (place request to match a permissive earlier rule)
- Content-type switching (JSON vs form) for denormalization differences
- Twig sandbox escape via `_self`/`registerUndefinedFilterCallback`

## Testing Methodology

1. **Recon** - Probe `/_profiler`, `/_wdt`, `/_fragment`, `app_dev.php`, `.env`, API docs
2. **SSTI** - Test reflected inputs with `{{7*7}}`; escalate via filter/_self tricks
3. **Deserialization** - Identify `unserialize`/serializer object denormalization; test object injection
4. **Authz** - Review firewall/access-control order, voters, API Platform `security`
5. **Injection** - DQL/DBAL, command, Twig `|raw`, XXE
6. **Mass assignment** - Serializer groups / form binding of privileged fields
7. **IDOR** - Entity access across users

## Validation

1. Profiler: show sensitive request/DB/secret data accessible in prod
2. SSTI: arithmetic then command/config proof
3. Authz: cross-user/role access with documented rule gap
4. Document debug-mode indicators and exact payloads

## False Positives

- `APP_ENV=prod`/`APP_DEBUG=0` with profiler disabled (404 on `/_profiler`)
- `{{7*7}}` reflected literally / autoescaped (not SSTI)
- Serializer using `groups` allowlists; forms with explicit fields
- Access-control rules correctly ordered returning 403
- Parameterized DQL/DBAL (`setParameter`)

## Impact

- RCE via Twig SSTI or PHP object injection
- Full disclosure via exposed profiler/debug
- Privilege escalation through access-control/voter gaps and mass assignment
- Data theft through DQL/DBAL injection and IDOR

## Pro Tips

1. `/_profiler` in production is a critical, high-yield finding — always probe it first
2. `createTemplate` with user input is the Symfony SSTI sink; `_self.env` enables sandbox escape
3. `access_control` is first-match-wins — order mistakes silently grant access
4. API Platform resources need explicit `security`/voter checks — test each operation
5. `unserialize()` on cookies/inputs is the PHP object-injection vector
6. Twig `|raw` and `unserialize` are the grep targets in white-box reviews
7. Pair with `insecure_deserialization` and `idor` for depth

## Summary

Symfony's biggest exposures are a leaked debug profiler, Twig SSTI, PHP object injection, and misordered firewall/voter rules. Lock `APP_ENV=prod`, never template user input, allowlist serializer fields, and verify access-control ordering and per-operation authorization.
