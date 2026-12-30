---
name: content_discovery
description: Content and endpoint discovery methodology covering crawling, brute forcing, archives, JS analysis, and parameter mining
---

# Content Discovery

Content discovery finds the hidden and unlinked surface of a web application: directories, files, API endpoints, parameters, and backups that are not in the navigation but are reachable. Thorough discovery is what separates a shallow test from a deep one. This skill is methodology; pair with tooling skills for exact commands.

## Sources of Endpoints

1. **Crawling** - Follow links/forms/JS-discovered routes (`katana`)
2. **Archives** - Historical/known URLs (`gau`, waybackurls, Common Crawl, URLScan)
3. **Brute force** - Wordlist-driven directory/file discovery (`ffuf`, `feroxbuster`)
4. **JavaScript analysis** - Extract routes, endpoints, params, and secrets from JS bundles/source maps
5. **Parameter mining** - Discover hidden parameters (`arjun`)
6. **Spec files** - `swagger.json`/`openapi.json`, `robots.txt`, `sitemap.xml`, `.well-known/`

## Workflow

### 1. Crawl

- Active crawl with `katana` (load skill `katana`); include JS parsing and known files
- Capture forms, methods, and parameters, not just URLs
- Authenticated crawl (with session) to reach post-login surface

### 2. Pull Historical URLs

- `gau` (load skill `gau`) across Wayback/CommonCrawl/OTX/URLScan, `--subs` for breadth
- Dedupe and blacklist static assets; keep parameterized URLs

### 3. Brute Force Paths

- `ffuf`/`feroxbuster` (load skills `ffuf`, `feroxbuster`) with context-appropriate wordlists
- Add tech-specific extensions (`php,asp,jsp,bak,old,zip,sql,env,json`)
- Cap recursion depth and rate; filter soft-404s by size/words/regex

### 4. Analyze JavaScript

- Download all JS bundles and source maps (`.map` → original source)
- Extract: API base URLs, route definitions, endpoint paths, parameter names
- Hunt secrets: API keys, tokens, internal hostnames, feature flags (load skill `information_disclosure`)
- For SPAs, enumerate client routes including hidden admin routes (load skills `react`, `angular`, `vue`)

### 5. Mine Parameters

- `arjun` (load skill `arjun`) on endpoints to find hidden/undocumented params
- Combine archive params with mined params for fuzzing inputs

### 6. Check Known/Spec Files

```
/robots.txt   /sitemap.xml   /.well-known/security.txt
/swagger.json /openapi.json  /api/docs  /graphql  /.git/  /.env
/.DS_Store    /backup.zip    /config.json  /actuator  /server-status
```

## High-Value Targets to Look For

- API schemas (Swagger/OpenAPI/GraphQL introspection) → full endpoint map
- Backup/config files (`.env`, `.git`, `*.bak`, `*.sql`, `config.*`)
- Admin/internal/debug endpoints, dev/staging artifacts
- Upload/import/export and report-generation endpoints
- Versioned API paths (`/v1/`, `/v2/`) and undocumented versions

## Wordlist Strategy

- General: SecLists `raft-*`, `directory-list`, `common.txt`
- Tech-specific: tailor to detected stack (e.g., PHP, IIS, Java, Spring `actuator`)
- API: `api`, `swagger`, GraphQL, versioned paths
- Backups/secrets: extensions and dotfiles
- Custom: generate from observed naming conventions and JS-extracted terms

## Scope & Safety

- Confirm authorization; set explicit rate limits and depth caps
- Exclude logout/destructive paths from recursion
- Avoid hammering production; prefer off-peak for heavy brute force

## Output

- A deduplicated endpoint/parameter inventory (crawled + archived + brute-forced + mined)
- Discovered spec files and their parsed endpoints
- Secrets/config exposures flagged for follow-up
- Prioritized inputs for injection/authz testing

## Pro Tips

1. JavaScript and source maps are the richest, most-overlooked source — always parse them
2. Swagger/OpenAPI/GraphQL introspection hands you the whole API map for free
3. Merge multiple sources (crawl + archive + brute + mine) and dedupe — each finds different things
4. Authenticated crawling reveals the post-login surface that brute force misses
5. Backup/dotfiles (`.env`, `.git`, `*.bak`) are high-impact quick wins
6. Filter soft-404s precisely or brute-force output becomes useless
7. Loop discovered params/endpoints into `dalfox`/`nuclei`/`arjun` for testing

## Summary

Most of an app's attack surface is unlinked, so combine crawling, archive mining, brute forcing, JavaScript analysis, parameter mining, and spec-file checks to enumerate it fully. Dedupe across sources, flag secrets and schemas, and feed the prioritized endpoints and parameters into focused vulnerability testing.
