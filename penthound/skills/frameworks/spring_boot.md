---
name: spring_boot
description: Security testing playbook for Spring Boot covering Actuator exposure, SpEL injection, Spring Security authorization drift, and Cloud Gateway misconfigurations
---

# Spring Boot

Security testing for Spring Boot and Spring Security applications. Focus on exposed Actuator endpoints, SpEL/Expression Language injection, method-level authorization gaps, unsafe deserialization, and Spring Cloud Gateway route manipulation. Pair with `ssti` for Thymeleaf/SpEL payloads and `rce` for gadget chains.

## Attack Surface

**Core Components**
- Spring MVC / WebFlux controllers and `@RestController` mappings
- Spring Security filter chain: form login, OAuth2 Resource Server, JWT, session cookies
- Method security: `@PreAuthorize`, `@Secured`, `@RolesAllowed` — often missing on some methods
- Spring Data JPA/JDBC — SQL injection via native queries and SpEL in `@Query`
- Thymeleaf, FreeMarker, Mustache template engines
- Spring Cloud Gateway, Zuul reverse proxies
- Actuator: health, env, heapdump, mappings, beans, loggers

**Deployment**
- Embedded Tomcat/Jetty/Undertow
- WAR on external servlet containers
- Reverse proxies stripping or adding path prefixes
- DevTools and H2 console in non-dev profiles

## High-Value Targets

### Spring Boot Actuator

Default/base path `/actuator` (or `/` in older apps):
```
/actuator
/actuator/health
/actuator/env
/actuator/heapdump
/actuator/mappings
/actuator/beans
/actuator/configprops
/actuator/loggers
/actuator/threaddump
/mappings          # legacy
/env
/heapdump
/trace             # Spring Boot 1.x
```

**Impact**
- `/actuator/env` — secrets in property sources, cloud credentials
- `/actuator/heapdump` — memory dump with session tokens and keys
- `/actuator/mappings` — full route map including hidden admin APIs
- `/actuator/loggers` — log level change enabling verbose error disclosure

Test with and without authentication; check management port `8081` separately from app port.

### SpEL & Expression Injection

Surfaces (see `ssti` for payloads):
- Thymeleaf `__${...}__` when attacker controls template fragment
- `@Value("#{...}")` with user input (misconfiguration)
- Spring Security `@PreAuthorize("hasPermission(#id, 'read')")` — SpEL in annotations when input reaches evaluation
- Data binding `@ModelAttribute` with class mode `FIELD` and malicious property names
- Spring Cloud Gateway `Route` definitions from dynamic config

**Thymeleaf SSTI (template source control required)**
```
${T(java.lang.Runtime).getRuntime().exec('id')}
```

### Authorization Drift

- Controller secured but service layer methods callable from internal endpoints
- `@PreAuthorize` on interface but not implementation (JDK proxy gaps)
- WebFlux routes without `@PreAuthorize` on handler methods
- Actuator endpoints excluded from security filter chain via `WebSecurityConfigurerAdapter`/`SecurityFilterChain` permitAll
- CORS + cookie session endpoints missing CSRF on state-changing JSON APIs

### Deserialization & Data Binding

- Jackson default typing (`enableDefaultTyping`) — gadget RCE
- XML decoders (XStream) in legacy integrations
- Mass assignment via `@RequestBody` entity with excessive setters
- `MultipartFile` upload paths leading to path traversal

### Spring Cloud Gateway

- Dynamic route definitions from admin APIs
- `StripPrefix`/`RewritePath` bypasses for auth paths
- Filter order allowing unauthenticated access to backend routes

## Reconnaissance

**Fingerprint**
```
GET /actuator/health
GET /v3/api-docs
GET /swagger-ui.html
GET /swagger-ui/index.html
Header: X-Application-Context
Error page: Whitelabel Error Page
```

**Source-aware**
- `application.properties` / `application.yml`: `management.endpoints.web.exposure.include`
- `@EnableWebSecurity`, `SecurityFilterChain` bean definitions
- Search: `@PreAuthorize`, `permitAll`, `antMatchers`, `requestMatchers`

## Methodology

1. Probe Actuator on app and management ports; download mappings for route inventory.
2. Map Spring Security rules vs discovered endpoints — find permitAll gaps.
3. Test role matrix on every `/api/**` path with user vs admin JWT/session.
4. Hunt SpEL/SSTI in email templates, PDF generators, and error customizers.
5. Review Jackson/XStream config in dependencies (`trivy` + source).
6. Test file upload/download and path traversal in `ResourceHttpRequestHandler`.

## Validation

- Actuator findings need demonstrated access to sensitive actuator (env, heapdump) not just `/health`.
- Auth bypass requires privileged action under low-privilege principal.
- SpEL/RCE requires proof of code execution or equivalent confirmed sink.

## Reporting

- Include Spring Boot version, exposed actuator list, and security config snippet if from source.
- Note management port separation and whether sensitive endpoints require authentication.
- Link to `ssti`, `rce`, `authentication_jwt` for chained findings.

## Related Skills

- `ssti` — SpEL and Thymeleaf payload details
- `rce` — Java deserialization gadgets
- `authentication_jwt` — OAuth2 Resource Server JWT validation
- `mass_assignment` — `@RequestBody` binding abuse
- `information_disclosure` — Actuator and error page leaks
