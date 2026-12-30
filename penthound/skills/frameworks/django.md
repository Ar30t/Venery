---
name: django
description: Security testing playbook for Django and Django REST Framework covering ORM, auth, middleware, serializers, and admin exposure
---

# Django

Security testing for Django and Django REST Framework (DRF) applications. Focus on middleware ordering gaps, serializer mass assignment, ORM authorization drift, and admin/debug exposure in production.

## Attack Surface

**Core Components**
- Middleware stack: SecurityMiddleware, SessionMiddleware, CsrfViewMiddleware, AuthenticationMiddleware, CommonMiddleware
- URL routing: `urlpatterns`, `include()`, namespace collisions, trailing slash behavior (`APPEND_SLASH`)
- Views: function-based, class-based (CBV), generic views, `@api_view` decorators
- Templates: Django template engine, context processors, autoescape settings

**Django REST Framework**
- Serializers: `ModelSerializer`, `HyperlinkedModelSerializer`, nested serializers, `read_only`/`write_only` fields
- ViewSets and routers: auto-generated CRUD endpoints, `@action` custom routes
- Permissions: `IsAuthenticated`, `IsAdminUser`, custom `BasePermission`, object-level checks
- Authentication: SessionAuthentication, TokenAuthentication, JWT (simplejwt), OAuth2 (django-oauth-toolkit)
- Throttling and pagination classes

**Data Layer**
- ORM: QuerySet filtering, `select_related`/`prefetch_related`, raw SQL via `.raw()` and `cursor.execute()`
- Models: `Meta.permissions`, custom managers, signals (`pre_save`, `post_save`)
- Multi-tenancy: schema-per-tenant, row-level filters, middleware-based tenant resolution

**Auth & Sessions**
- Built-in `User` model, `Group`/`Permission`, `@login_required`, `@permission_required`
- Session engine, cookie flags (`SESSION_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SAMESITE`)
- Password reset tokens, email verification flows

**Deployment**
- `DEBUG=True` in production, `ALLOWED_HOSTS` bypass, static/media file serving
- WSGI/ASGI (Gunicorn, uWSGI, Daphne), reverse proxy header trust
- Celery/Redis/RabbitMQ task queues, management commands exposed via web

## High-Value Targets

- `/admin/` Django admin panel (default path, custom mounts)
- DRF browsable API (`/api/`, `/api/v1/`) and `/api-auth/` login
- Token/JWT endpoints: `/api/token/`, `/api/token/refresh/`, OAuth authorize/callback
- File upload endpoints, import/export views, report generators
- WebSocket consumers (Django Channels) sharing logic with HTTP views
- Management-style endpoints: health checks, metrics, debug toolbar remnants
- Password reset, email change, account activation links
- Bulk update/delete endpoints and nested serializer writes

## Reconnaissance

**Endpoint Discovery**
```
GET /admin/
GET /api/
GET /api/v1/
GET /api/schema/
GET /api/docs/
GET /swagger/
GET /redoc/
GET /openapi.json
GET /__debug__/          # django-debug-toolbar (should not exist in prod)
GET /static/admin/       # confirms Django admin assets
GET /robots.txt
GET /sitemap.xml
```

**Settings Leakage Indicators**
- Verbose 500 error pages with stack traces (`DEBUG=True`)
- `DisallowedHost` errors revealing internal hostnames
- DRF browsable API HTML forms listing all fields on serializers
- `X-Frame-Options` absent on admin/login pages

**Source-Aware Mapping (white-box)**

Search cloned repos for:
- `urlpatterns`, `router.register`, `@action` decorators
- `permission_classes`, `authentication_classes` per view vs global defaults in `REST_FRAMEWORK` settings
- Serializers with `fields = '__all__'` or missing `read_only_fields`
- Raw SQL: `.raw(`, `cursor.execute(`, `extra(where=`
- `@csrf_exempt` decorators
- Custom middleware order in `MIDDLEWARE` setting

## Key Vulnerabilities

### Authentication & Authorization

**DRF Permission Gaps**
- Global `DEFAULT_PERMISSION_CLASSES = [AllowAny]` with per-view auth only on sensitive routes
- `IsAuthenticated` without object-level checks: authenticated user A accesses user B's objects
- Custom permissions checking groups but not object ownership
- `@action(detail=True)` routes missing permission_classes override
- TokenAuthentication tokens never rotated; long-lived API keys in URL query params

**Session Weaknesses**
- Session fixation if session key not rotated on login
- Missing CSRF on session-authenticated API endpoints using SessionAuthentication
- `SESSION_COOKIE_SAMESITE=None` without Secure flag
- Concurrent session limits not enforced

**Admin Access**
- Weak admin credentials, default `/admin/` path
- Staff users (`is_staff=True`) with excessive model permissions
- Admin actions (bulk delete, custom actions) without audit logging
- `ModelAdmin.readonly_fields` bypass via direct API if serializers expose same fields

### Mass Assignment & Serializers

**Serializer Over-Exposure**
```python
# Vulnerable pattern
class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = '__all__'  # exposes is_staff, is_superuser, password hash fields
```

Test injecting: `is_staff`, `is_superuser`, `groups`, `user_permissions`, `role`, `balance`, `verified`, `tenant_id`, `owner_id`.

**Nested Write Abuse**
- Writable nested serializers creating/updating related objects without ownership checks
- `create()`/`update()` overrides that trust `validated_data` without field allowlists
- Partial updates (`PATCH`) accepting fields marked read-only in GET responses

**Content-Type Differentials**
```
application/json ↔ multipart/form-data ↔ application/x-www-form-urlencoded
```
DRF parsers may bind differently; test duplicate keys and nested form encoding (`profile[role]=admin`).

### CSRF & CORS

**CSRF Bypass Vectors**
- `@csrf_exempt` on state-changing views
- SessionAuthentication on API endpoints without CSRF token (DRF exempts CSRF for non-session auth, but SessionAuthentication requires it)
- CSRF trusted origins misconfigured: `CSRF_TRUSTED_ORIGINS` too broad
- Login CSRF if login view lacks CSRF protection

**CORS Misconfiguration**
- `django-cors-headers` with `CORS_ALLOW_ALL_ORIGINS = True` and credentials
- Regex-based `CORS_ALLOWED_ORIGIN_REGEXES` matching attacker domains
- Preflight vs actual request origin validation gaps

### ORM & Injection

**SQL Injection**
- `.raw()`, `.extra()`, `RawSQL`, manual `cursor.execute()` with string formatting
- `filter(**request.GET)` allowing column name injection via `**kwargs` unpacking
- Admin `search_fields` with unsafe lookups

**ORM Authorization Bypass**
- `get_queryset()` filtering by user on list but not on retrieve/update/destroy
- `lookup_field` / `lookup_url_kwarg` IDOR: `/api/orders/123/` accessible cross-user
- Optimistic locking absent on concurrent updates (race on balance/quota fields)

### Server-Side Vulnerabilities

**SSTI (Django Templates)**
```django
{{7*7}}
{% debug %}
```
Custom filters, `|safe` filter on user input, `mark_safe()` misuse.

**SSRF**
- Views fetching remote URLs for imports, avatars, webhooks, PDF generation
- Test loopback, cloud metadata (see ssrf skill), redirect chains
- `ALLOWED_HOSTS` does not protect outbound fetches

**Path Traversal & File Handling**
- `FileField`/`ImageField` uploads with path traversal in filename
- `django.views.static.serve` or custom file download views without authorization
- Media files served from predictable URLs (`/media/uploads/{filename}`)

**Host Header & Redirect Attacks**
- `ALLOWED_HOSTS = ['*']` or missing entries enabling password reset poisoning
- `django.contrib.sites` generating absolute URLs from Host header
- Open redirects via `next` parameter on login views

### Middleware & Configuration

**Debug Exposure**
- `DEBUG=True`: full stack traces, settings dump, SQL queries in error pages
- `django-debug-toolbar` accessible externally
- `SECRET_KEY` leaked in error pages or committed to repos

**Middleware Order Issues**
- Custom auth middleware placed after view execution
- Tenant middleware not applied to all URL patterns (admin, static, API sub-mounts)
- SecurityMiddleware HSTS/redirect settings inconsistent behind load balancers

**Channels / WebSocket**
- Consumers missing authentication on connect
- Group/channel IDOR (subscribe to other users' notification groups)
- Auth enforced at connect but not per-message

## Bypass Techniques

- Trailing slash variants: `/api/users` vs `/api/users/` (`APPEND_SLASH` redirect behavior)
- HTTP method override or alternate methods on ViewSet actions
- API versioning path/header confusion (`/api/v1/` vs `/api/v2/`)
- Pagination cursor manipulation exposing other users' records
- `format=` query param on browsable API switching renderers
- Race conditions on ORM `get_or_create` and balance/quota updates

## Testing Methodology

1. **Enumerate** - Map urlpatterns, DRF routers, `@action` routes, admin registration
2. **Auth matrix** - Test each endpoint as anonymous, authenticated user, staff, superuser
3. **Serializer audit** - For each write endpoint, attempt privilege/ownership field injection
4. **Object-level IDOR** - Swap resource IDs across users/tenants on list, retrieve, update, delete
5. **Middleware parity** - Verify CSRF, auth, and tenant middleware on all mounts including admin and Channels
6. **Config probe** - Check for DEBUG, admin exposure, browsable API, schema docs in production
7. **Cross-channel** - Compare HTTP API authorization with WebSocket consumer enforcement

## Validation Requirements

- Side-by-side requests showing cross-user or cross-tenant access (User A vs User B)
- Mass assignment proof: field injected via POST/PATCH reflected in subsequent GET or admin view
- CSRF proof: state-changing request without token succeeds on session-authenticated endpoint
- IDOR with explicit object IDs and ownership mismatch documented
- DEBUG/admin exposure confirmed with safe read-only probe (no destructive admin actions)
- Serializer field list compared against successful injection payload

## False Positives

- `IsAdminUser` blocking non-staff users correctly returns 403 (not a finding)
- CSRF failures on session-auth endpoints indicate working protection
- `ALLOWED_HOSTS` rejection (`400 Bad Request`) means host validation is active
- Browsable API visible but all write operations require valid auth and object permissions
- Fields in serializer `Meta.fields` that are blocked by `read_only_fields` or custom validation

## Pro Tips

1. DRF routers auto-generate list/create/retrieve/update/destroy — test all five even if UI only uses list/create
2. Check `get_queryset()` vs `get_object()` — filtering gaps on detail views are common
3. `fields = '__all__'` in serializers is almost always worth testing with `is_staff`/`is_superuser`
4. Admin at `/admin/` is low-hanging fruit; also fuzz `/{admin,manage,backend,dashboard}/`
5. SessionAuthentication + AJAX from SPA often has CSRF gaps — test with and without `X-CSRFToken` header
6. Compare `REST_FRAMEWORK` defaults in settings.py against per-view overrides in white-box scans
7. Django signals (`post_save`) may bypass view-level authorization — trace signal handlers for privilege changes
