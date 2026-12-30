---
name: rails
description: Security testing playbook for Ruby on Rails covering mass assignment, strong params, deserialization, and secret_key_base
---

# Ruby on Rails

Security testing for Ruby on Rails applications and Rails APIs. Focus on mass assignment via strong-parameters gaps, dangerous deserialization (Marshal/YAML/cookies), `secret_key_base` exposure, SQL injection through unsafe ActiveRecord usage, and SSTI/RCE in ERB.

## Attack Surface

**Core**
- Routing: `config/routes.rb`, RESTful resources, member/collection routes
- Controllers: strong parameters (`params.require(...).permit(...)`), `before_action` filters
- ActiveRecord: query interface, raw SQL methods, scopes
- Views: ERB templates, `render`, `raw`/`html_safe`
- Sessions: cookie store (signed+encrypted via `secret_key_base`)

**Config**
- `secret_key_base`, `credentials.yml.enc`, `master.key`, `config.force_ssl`
- `protect_from_forgery`, `config.action_controller.permit_all_parameters`

## High-Value Targets

- Endpoints with weak/over-broad `permit(...)` (mass assignment)
- Leaked `secret_key_base`/`master.key` → cookie/Marshal RCE
- `render inline:` / ERB with user input (SSTI)
- Raw SQL via `where("... #{}")`, `find_by_sql`, `order(params[...])`
- File upload, import, and admin endpoints

## Reconnaissance

```
GET /rails/info/routes        # dev only, route list
GET /assets/  /packs/
GET /sidekiq  /admin  /api/v1/
GET /500 /404                 # error page style
```
- `Set-Cookie: _<app>_session=` (encrypted cookie store)
- Server header / `X-Powered-By` hints, CSRF meta tags in HTML
- Source-aware: grep `permit(`, `permit!`, `params[`, `where("`, `find_by_sql`, `Marshal.load`, `YAML.load`, `render inline:`, `html_safe`, `send(`, `constantize`

## Key Vulnerabilities

### Mass Assignment

- `params.permit!` or over-broad `permit(:role, :admin, ...)` exposing sensitive attributes
- Nested attributes (`accepts_nested_attributes_for`) permitting privileged child fields
- Legacy `attr_accessible`/`attr_protected` misconfig
- Test injecting `admin`, `role`, `user_id`, `account_id`, `verified`, `balance`

### Deserialization & Secret Exposure

- `Marshal.load`/`YAML.load` on untrusted data → RCE (load skill `insecure_deserialization`)
- Leaked `secret_key_base` → forge signed/encrypted session cookie → Marshal RCE in older apps
- `master.key`/`credentials.yml.enc` committed or exposed
- Cookie store stored objects deserialized on read

### SQL Injection

- String-interpolated conditions: `where("name = '#{params[:name]}'")`
- `order(params[:sort])`, `pluck`, `find_by_sql`, `exists?(...)` with raw input
- `calculate`/`group` with unsanitized column names (load skill `sql_injection`)

### SSTI / Code Execution

- `render inline: params[:tpl]` or ERB built from input
- `constantize`/`safe_constantize`/`send(params[...])` → arbitrary method/class invocation
- `eval`, `instance_eval` with user data

### CSRF & Redirects

- `protect_from_forgery` skipped (`skip_before_action :verify_authenticity_token`) on state-changing actions
- API mode without token/origin checks
- `redirect_to params[:url]` open redirect (load skill `open_redirect`)
- Host header / reset poisoning (load skill `password_reset_poisoning`)

### Authorization

- Missing/incorrect Pundit/CanCanCan checks; IDOR via `Model.find(params[:id])` without scoping (load skill `idor`)
- `before_action` auth missing on some actions; admin namespaces unprotected

## Bypass Techniques

- Format/`.json`/`.xml` suffix changing rendering and parsers (legacy XML/YAML param parsing was a famous RCE)
- Nested/array params to reach unintended permit branches
- Strong-param bypass via differently-named keys mapped by the model
- Content-type switching for parameter parsing differences

## Testing Methodology

1. **Recon** - Routes, session cookie, error mode, exposed dev endpoints
2. **Mass assignment** - For each create/update, inject privileged attributes; test nested attrs
3. **Secrets** - Hunt `secret_key_base`/`master.key` exposure; if found, attempt cookie forgery
4. **SQLi** - Probe `order`, `where`, search, and raw SQL sinks
5. **SSTI/code** - Test `render inline`, `constantize`, `send`, `eval` paths
6. **CSRF/redirect** - Verify forgery protection and redirect targets
7. **Authz** - Pundit/CanCan coverage and IDOR across users

## Validation

1. Mass assignment: injected attribute reflected in subsequent read/admin view
2. Deserialization/secret: demonstrate forged cookie or controlled object → impact (OAST/RCE proof)
3. SQLi: error/time/OAST-based proof tied to the parameter
4. Document the source of any leaked secret and exact payloads

## False Positives

- Strict `permit(...)` listing only safe attributes
- `secret_key_base` from env/credentials, not exposed
- Parameterized ActiveRecord (`where(name: x)`, placeholders `where("name = ?", x)`)
- `verify_authenticity_token` enforced on mutating actions
- Pundit/CanCan policies returning 403 correctly

## Impact

- RCE via deserialization, leaked secrets, or SSTI
- Privilege escalation via mass assignment and forged sessions
- Data theft through SQLi and IDOR

## Pro Tips

1. Mass assignment is the classic Rails bug — always test `admin`/`role` injection
2. A leaked `secret_key_base` is critical: cookie forgery and, in older apps, Marshal RCE
3. `order(params[:sort])` is a frequently-missed SQLi sink
4. `constantize`/`send` with user input is a quiet code-execution vector
5. Check `skip_before_action :verify_authenticity_token` for CSRF gaps in APIs
6. Use placeholders (`?`/named) — flag any string-interpolated SQL
7. In white-box, grep for `permit!`, `Marshal.load`, `YAML.load`, `render inline:`, `html_safe`

## Summary

Rails is secure by default but easily undermined by over-permissive parameters, exposed secrets, and unsafe deserialization or raw SQL. Test attribute injection on every write, hunt for `secret_key_base` exposure, and verify parameterized queries plus enforced CSRF and authorization.
