---
name: flask
description: Security testing playbook for Flask and Flask-based APIs covering SSTI, session signing, debug console, and blueprints
---

# Flask

Security testing for Flask applications and Flask-based APIs (Flask-RESTful, Flask-RESTX, Connexion). Focus on Jinja2 SSTI, client-side signed sessions, the Werkzeug debug console, route/blueprint authorization gaps, and unsafe deserialization or config exposure.

## Attack Surface

**Core**
- Routing: `@app.route`, `@blueprint.route`, `<converters>`, `methods=[...]`
- Templates: Jinja2 (`render_template`, `render_template_string`), autoescape scope
- Sessions: itsdangerous-signed cookies (client-side, not encrypted by default)
- Extensions: Flask-Login, Flask-WTF (CSRF), Flask-SQLAlchemy, Flask-JWT-Extended, Flask-CORS

**Config & Debug**
- `SECRET_KEY`, `DEBUG`, `app.run(debug=True)` Werkzeug debugger/PIN
- Blueprint registration, `before_request` hooks, error handlers

## High-Value Targets

- `render_template_string` with user input (SSTI → RCE)
- Werkzeug interactive debugger (`/console`) exposed in production
- Endpoints relying on weak/leaked `SECRET_KEY` for session integrity
- Admin/internal blueprints with missing auth decorators
- File upload, import, and report endpoints

## Reconnaissance

```
GET /console            # Werkzeug debugger (must not exist in prod)
GET /static/
GET /api/  /api/v1/  /swagger.json  /openapi.json
GET /admin/  /debug/  /metrics/
```
- Error pages revealing `DEBUG=True` (interactive traceback + console)
- Cookie named `session` with `.`-separated signed value (itsdangerous)
- Source-aware: grep `render_template_string`, `debug=True`, `SECRET_KEY`, `eval(`, `pickle.loads`, `subprocess`, `@app.route` without auth decorator

## Key Vulnerabilities

### SSTI (Jinja2)

- `render_template_string(user_input)` or templates concatenating user data
- Detection: `{{7*7}}` → `49`; confirm with `{{config}}`
- Escalation to RCE via Python object traversal:
  - `{{ ''.__class__.__mro__[1].__subclasses__() }}` then a class with `os`/`subprocess`
  - `{{ cycler.__init__.__globals__.os.popen('id').read() }}`
  - `{{ request.application.__globals__ }}`
- `{{config}}` leaks `SECRET_KEY` → forge sessions

### Session Forgery

- Flask sessions are signed, not encrypted: contents are base64-readable
- Leaked/weak `SECRET_KEY` (default, committed, brute-forceable) → forge `session` cookie (flask-unsign)
- Set arbitrary `user_id`/`role`/`is_admin` claims for privilege escalation

### Werkzeug Debug Console

- `DEBUG=True` exposes the interactive debugger with a PIN-protected `/console`
- The PIN is derivable from predictable host/machine data in some setups → RCE
- Even without PIN crack, debug tracebacks leak source, env, and secrets

### Authorization Gaps

- Routes missing `@login_required` / custom auth decorators
- `before_request` auth applied per-blueprint but not to all blueprints
- IDOR: object IDs in routes without ownership checks (load skill `idor`)
- Method confusion: handler allowing unintended HTTP methods

### CSRF & CORS

- Flask has no built-in CSRF; if Flask-WTF not applied to state-changing routes → CSRF
- Flask-CORS with `origins="*"` plus `supports_credentials=True` (load skill `cors_misconfiguration`)

### Injection & Deserialization

- Raw SQL via string formatting (load skill `sql_injection`); SQLAlchemy `text()` misuse
- `pickle.loads`, `yaml.load` on untrusted data (load skill `insecure_deserialization`)
- `subprocess`/`os.system` with user input (load skill `command_injection`)

## Bypass Techniques

- URL converter quirks (`<path:...>` capturing `/`) for path traversal/route confusion
- Trailing slash redirect behavior changing auth context
- Content-type switching for parser differences (JSON vs form)
- SSTI filter bypass via attribute/`|attr()` access and string concatenation

## Testing Methodology

1. **Recon** - Detect debug mode, session cookie format, exposed `/console`, API schema
2. **SSTI** - Probe every reflected field with `{{7*7}}`; escalate to `{{config}}`/RCE
3. **Session** - Decode the cookie; attempt forgery with weak/leaked SECRET_KEY
4. **Authz** - Map routes/blueprints; test each without/with auth and across users
5. **CSRF/CORS** - Verify CSRF on state-changing routes; test CORS reflection
6. **Injection** - SQL/command/deserialization sinks from params
7. **Debugger** - If DEBUG on, attempt console access / PIN derivation (authorized)

## Validation

1. SSTI: show arithmetic eval then config/RCE proof
2. Session forgery: present a self-signed cookie granting elevated access
3. Authz: side-by-side cross-user/role access
4. Document SECRET_KEY exposure source and exact payloads

## False Positives

- `{{7*7}}` reflected literally (autoescaped, not evaluated) — not SSTI
- Strong random `SECRET_KEY` from env making forgery infeasible
- `DEBUG=False` in production (generic 500, no console)
- Routes protected by `before_request`/decorators returning 401/403 correctly
- CSRF tokens enforced via Flask-WTF on state-changing endpoints

## Impact

- RCE via SSTI or the Werkzeug console
- Privilege escalation/account takeover via forged sessions
- Data exposure through debug tracebacks and injection
- CSRF/CORS-driven account actions

## Pro Tips

1. Always test `render_template_string` paths — Flask SSTI is a top RCE source
2. `{{config}}` dumping `SECRET_KEY` chains straight to session forgery (flask-unsign)
3. Flask sessions are readable — never store secrets client-side; check what's in the cookie
4. A live Werkzeug console in prod is critical RCE; debug tracebacks alone leak plenty
5. Flask ships no CSRF by default — confirm Flask-WTF coverage on every mutating route
6. Watch `<path:...>` converters for traversal and route-auth confusion
7. In white-box, grep for `debug=True`, `render_template_string`, `pickle`, raw SQL

## Summary

Flask's minimalism means security depends on explicit choices: client-side signed sessions hinge on `SECRET_KEY`, templates can become RCE via SSTI, and CSRF/auth must be added deliberately. Probe templating, decode the session cookie, and verify every route enforces authentication and authorization.
