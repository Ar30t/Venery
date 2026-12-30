---
name: jenkins
description: Jenkins CI/CD security testing for unauthenticated access, script console RCE, pipeline injection, and credential theft
---

# Jenkins

Security testing for Jenkins CI/CD servers. Jenkins holds powerful build capabilities and stored credentials, so unauthenticated access, the Groovy script console, pipeline/job injection, and plugin CVEs commonly lead to RCE and mass credential theft across the SDLC.

## Attack Surface

**Service**
- Web UI / port 8080 (and 50000 agent port), `/api/json`
- Authentication & authorization (matrix/project-based, "Anyone can do anything")
- Script console (`/script`), CLI (`/cli`), Groovy pipelines
- Plugins (huge CVE surface), credentials store, build agents/nodes

## High-Value Targets

- Unauthenticated/anonymous-readable instances
- `/script` Groovy console (direct RCE)
- Stored credentials (cloud keys, SSH, registry, tokens)
- Pipeline definitions accepting unsanitized parameters
- Vulnerable plugins (known RCE/auth-bypass CVEs)

## Reconnaissance

```
GET /                     # login / dashboard; check anonymous access
GET /api/json?pretty=true # jobs, views, nodes if readable
GET /script               # Groovy console (admin)
GET /manage               # config
GET /asynchPeople/        # user enumeration
GET /oops /whoAmI/api/json
GET /pluginManager/api/json?depth=1   # plugin inventory + versions
```
- Version: footer / `X-Jenkins` header → map to CVEs
- Check `/login` vs anonymous dashboard access; `/cli` availability

## Key Vulnerabilities

### Unauthenticated / Misconfigured Authorization

- "Anyone can do anything" or anonymous read/build/configure
- Job/build details, console logs, and `/api/json` readable anonymously (leak secrets, internal info)
- Signup enabled allowing self-registration
- Anonymous access to `/script` (instant RCE)

### Script Console RCE

- `/script` runs arbitrary Groovy on the master: `println "id".execute().text`
- Read credentials from the Groovy console
- Node/agent script consoles for lateral movement

### Pipeline / Job Injection

- Build parameters interpolated into shell steps → command injection (load skill `command_injection`)
- `sh "deploy ${params.TARGET}"` with attacker-controlled params
- Groovy pipeline injection where untrusted input reaches `evaluate`/script
- SCM webhook/trigger abuse to run builds with attacker input
- `@Library` / shared-library poisoning

### Credential Theft

- Stored credentials extractable via script console or job config
- Credentials echoed in build logs (masking gaps)
- `credentials.xml`/`secrets/` and master key on disk (with file access)

### Plugin & CLI CVEs

- Classic CLI deserialization RCE (CVE-2015/2017), Stapler path traversal (CVE-2018-1000861)
- Recent arbitrary file read via CLI (CVE-2024-23897) leaking secrets → RCE chain
- Many plugin-specific RCE/auth-bypass/SSRF CVEs — inventory and map

### SSRF & Misc

- Plugins/features making server-side requests (load skill `ssrf`)
- XXE in config/plugin parsers (load skill `xxe`)

## Testing Methodology

1. **Access check** - Anonymous dashboard/API/script/CLI reachability
2. **Version & plugins** - Fingerprint Jenkins and plugin versions; map CVEs
3. **Script console** - If reachable, confirm RCE (benign `id`/OAST)
4. **API enumeration** - Jobs, nodes, users, build logs for secrets/info leak
5. **Pipeline injection** - Build params into shell/Groovy steps
6. **Credentials** - Extraction via console/config/logs (authorized)
7. **CLI/plugin CVEs** - Test version-specific exploits (e.g., CVE-2024-23897 file read)

## Validation

1. For RCE, show controlled command output (`id`/OAST) via script console or injection
2. For access, show anonymous-readable jobs/secrets/config
3. For credential theft, demonstrate retrieval of a (redacted) stored secret
4. Document version, plugins, endpoint, and exact requests

## False Positives

- Authentication required with least-privilege matrix authorization
- `/script` and `/cli` restricted to admins / disabled
- Build params validated/quoted preventing shell injection
- Credentials masked in logs and not console-extractable by non-admins
- Patched version with vulnerable plugins removed/updated

## Impact

- RCE on the Jenkins master and agents → SDLC compromise
- Mass theft of cloud/SCM/registry credentials
- Supply-chain compromise via poisoned builds/artifacts
- Lateral movement across the build infrastructure

## Pro Tips

1. Check anonymous access to `/script` first — it is immediate, no-auth RCE when open
2. `/api/json` and build console logs leak secrets even with read-only anonymous access
3. Build parameters into `sh` steps are a reliable command-injection vector
4. CVE-2024-23897 (CLI arbitrary file read) leaks secrets that chain to RCE — check version
5. The Groovy console can dump every stored credential — demonstrate carefully
6. Inventory plugins precisely; most Jenkins RCEs are plugin-specific
7. Pair with `command_injection`, `ssrf`, and `dependency_confusion`

## Summary

Jenkins is a high-value target combining RCE primitives (script console, pipeline injection, CLI/plugin CVEs) with a credential trove. Require authentication with least-privilege authorization, lock down the script console and CLI, validate build parameters, mask and restrict credentials, and keep Jenkins and plugins patched.
