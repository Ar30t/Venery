---
name: wordpress
description: Security testing playbook for WordPress core, plugins, themes, REST API, and XML-RPC
---

# WordPress

Security testing for WordPress sites. The core is relatively hardened; the real attack surface is plugins and themes, the REST API, XML-RPC, user/auth flows, and misconfigured file permissions. For automated scanning, pair with the `wpscan` tooling skill.

## Attack Surface

**Core & Config**
- `wp-login.php`, `wp-admin/`, `wp-cron.php`, `xmlrpc.php`
- REST API `/wp-json/`
- `wp-config.php`, `.htaccess`, uploads dir, debug log

**Extensions**
- Plugins (`/wp-content/plugins/`) and themes (`/wp-content/themes/`) — primary vuln source
- AJAX handlers (`admin-ajax.php` actions, `wp_ajax_*` / `wp_ajax_nopriv_*`)

## High-Value Targets

- Outdated/vulnerable plugins and themes (known CVEs)
- `admin-ajax.php` `nopriv` actions exposing privileged functionality
- REST API user enumeration and unauthenticated endpoints
- Arbitrary file upload via plugin media handlers
- `xmlrpc.php` for brute force amplification and SSRF (pingback)

## Reconnaissance

```
GET /?rest_route=/wp/v2/users        # user enumeration (or /wp-json/wp/v2/users)
GET /wp-json/                        # REST API root, routes
GET /xmlrpc.php                      # POST system.listMethods
GET /wp-content/plugins/<plugin>/readme.txt   # version disclosure
GET /wp-login.php  /wp-admin/
GET /?author=1                       # author enum -> username
GET /wp-content/debug.log            # if WP_DEBUG_LOG misconfigured
```
- Version: `<meta name="generator">`, `readme.html`, `/wp-includes/` asset versions
- Use the `wpscan` skill for enumeration and vuln DB matching

## Key Vulnerabilities

### Plugin / Theme Vulnerabilities

- Known CVEs (RCE, SQLi, XSS, auth bypass, arbitrary file upload/download)
- Vulnerable AJAX/REST endpoints added by plugins without capability checks
- Nulled/pirated themes with backdoors

### Authentication & Enumeration

- Username enumeration via author archives, REST `/wp/v2/users`, login error differences
- Weak credentials; brute force via `wp-login.php` and XML-RPC `system.multicall` amplification
- Missing MFA; password reset weaknesses (load skill `password_reset_poisoning`)

### XML-RPC Abuse

- `system.multicall` to amplify brute force (many attempts per request)
- `pingback.ping` for SSRF and port scanning (load skill `ssrf`)
- DDoS amplification via pingbacks

### REST API Issues

- Unauthenticated endpoints leaking data (users, posts, settings)
- Plugin-registered routes missing `permission_callback`
- IDOR via post/user IDs (load skill `idor`)

### File Upload / Inclusion

- Plugin media handlers allowing PHP/SVG/dangerous types (load skill `insecure_file_uploads`)
- LFI/path traversal in plugin download/preview handlers (load skill `path_traversal_lfi_rfi`)
- Webshell upload to `wp-content/uploads/`

### Privilege Escalation & Mass Assignment

- AJAX `nopriv` handlers performing admin actions
- User-meta / role manipulation via vulnerable endpoints
- `wp-config.php` or DB credential exposure → full compromise

### Configuration

- Directory listing on `wp-content/uploads`, exposed `wp-config.php~`/backups
- `WP_DEBUG`/`debug.log` exposing secrets and paths
- Exposed `/wp-admin/install.php` or setup files

## Testing Methodology

1. **Fingerprint** - Core version, plugins, themes and their versions (use `wpscan`)
2. **Known vulns** - Match versions to CVE DB; prioritize RCE/auth-bypass/SQLi
3. **Enumerate users** - REST/author archives; feed brute force (rate-limited)
4. **XML-RPC** - listMethods, multicall amplification, pingback SSRF
5. **REST audit** - Unauthenticated/permission-less routes, IDOR
6. **Upload/LFI** - Plugin media and file handlers
7. **Config exposure** - Backups, debug logs, directory listing

## Validation

1. For plugin CVEs, demonstrate the specific exploit against the confirmed version
2. For enumeration, list recovered usernames; for XML-RPC, show multicall/pingback behavior
3. For uploads, show a successfully uploaded executable/SVG retrieved back
4. Document plugin/theme name+version, endpoint, and exact requests

## False Positives

- Version-based CVE matches not actually exploitable on the running config
- REST `/wp/v2/users` returning only public author data (default behavior, low severity)
- XML-RPC disabled or rate-limited
- Upload handlers that re-encode/validate and store outside webroot
- WAF/security plugin blocking the tested vectors

## Impact

- Full site compromise (RCE/webshell) via vulnerable plugins or uploads
- Admin account takeover via brute force or auth-bypass plugins
- Data theft via SQLi/REST IDOR; SSRF/DDoS via XML-RPC

## Pro Tips

1. Plugins/themes are where the bugs are — enumerate and version them precisely with `wpscan`
2. `admin-ajax.php` `nopriv` actions are a recurring privilege-escalation source
3. XML-RPC `system.multicall` turns slow brute force into fast brute force — test or recommend disabling
4. REST `permission_callback` omissions on plugin routes expose data/actions
5. Author/REST user enumeration makes targeted brute force reliable
6. Check `wp-content/uploads` for directory listing and webshell paths
7. Always confirm exploitability; version-only matches are not findings

## Summary

WordPress security hinges on its plugins, themes, REST API, and XML-RPC far more than the core. Fingerprint every extension, match and verify known vulnerabilities, and test the REST/AJAX/upload surfaces for missing capability checks and file-handling flaws.
