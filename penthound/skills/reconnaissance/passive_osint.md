---
name: passive_osint
description: Passive reconnaissance and OSINT playbook for attack surface mapping without active target interaction — DNS, certificates, archives, code leaks, and source aggregation
---

# Passive OSINT Reconnaissance

Passive reconnaissance collects attack surface intelligence without sending probes directly to the target's infrastructure. Use public sources, third-party datasets, and cached records to map domains, subdomains, endpoints, technologies, and leaked secrets before active scanning.

## Scope & Rules

**Passive (in scope for this skill)**
- Querying public databases, search engines, certificate logs, DNS resolvers for cached records
- Reading archived snapshots, public code repos, paste sites, job postings, mobile app stores
- Using OSINT aggregators that pre-collect data (SecurityTrails-style sources via subfinder providers)
- Analyzing downloaded public artifacts (sitemap, robots.txt from prior crawls, public APK/IPA metadata)

**Active (defer to tooling skills)**
- Port scanning, direct HTTP probing, brute force — use `httpx`, `naabu`, `nmap`, `ffuf`, `nuclei` after passive phase
- Subdomain brute force with wordlists (use `subfinder` passive mode first; active DNS brute is separate)
- Sending requests to target IPs to validate live hosts

**Operational discipline**
- Prefer `-rl` rate limits on aggregator APIs
- Store outputs to files for downstream chaining (`subfinder.jsonl` → `httpx`)
- Attribute findings to source (CT log, GitHub, Wayback) for validation and false positive reduction

## Attack Surface Outputs

Passive recon should produce:
- Root domain and subsidiary domains (acquisitions, brands, regional TLDs)
- Subdomain inventory with source attribution
- Historical URLs, parameters, and API paths (Wayback, Common Crawl)
- Technology hints (headers, JS libraries, error pages from archives)
- Email patterns, employee names, org structure (for cred stuffing scope — document only if in scope)
- Cloud assets: S3 bucket names, Azure blobs, GCP buckets from code leaks and DNS
- ASN and IP ranges (for scope confirmation, not scanning until authorized)
- Git repos, CI configs, exposed `.env` patterns, API keys (treat as findings)

## High-Value Sources

### Certificate Transparency

CT logs reveal subdomains from SSL certificate issuance:
- crt.sh: `https://crt.sh/?q=%.{domain}&output=json`
- Censys/Google CT search (via subfinder `-all` providers)

Extract: subdomain names, wildcard certs (`*.api.example.com` → fuzz `api` prefix), internal names (`staging`, `dev`, `jenkins`, `vpn`).

### DNS (Passive)

- Historical/passive DNS via OSINT providers (subfinder sources: SecurityTrails, DNSDB, etc.)
- NS, MX, TXT records: SPF (`include:` reveals mail vendors), DMARC, DKIM selectors
- TXT records: domain verification tokens, `google-site-verification`, `_acme-challenge`, Firebase, Atlassian
- CNAME chains: CDN, SaaS (Heroku, GitHub Pages, Shopify, Azure, CloudFront) — subdomain takeover candidates
- SOA and serial patterns for zone transfer misconfig (zone transfer itself is active — note NS only passively)

### Subdomain Aggregation

Use subfinder passive enumeration (see subfinder skill):
```
subfinder -d example.com -all -recursive -rl 20 -timeout 30 -silent -oJ -o subfinder.jsonl
```

Prioritize sources with API keys configured in provider config. Low results may indicate missing keys, not absent subdomains.

### Web Archives

**Wayback Machine (CDX API)**
```
https://web.archive.org/cdx/search/cdx?url=*.example.com/*&output=json&fl=original,timestamp,statuscode,mimetype&collapse=urlkey
```

Extract: old admin URLs, API paths, query parameters, `.js`/`.map` files, config endpoints (`/config.json`, `/settings`, `/.env` — usually 404 now but path reveals intent).

**Common Crawl, Archive.today** — supplemental URL discovery.

### Search Engine Dorks

Document URLs and snippets; do not rely solely on dorks without verification in later phases.

```
site:example.com ext:json OR ext:xml OR ext:yaml
site:example.com inurl:api OR inurl:admin OR inurl:debug
site:example.com filetype:pdf "confidential" OR "internal"
site:github.com "example.com" api_key OR secret OR password OR AWS_
site:gitlab.com "example.com"
site:pastebin.com "example.com"
site:trello.com "example.com"
site:*.atlassian.net "example.com"
```

### Code & Secret Leaks

**GitHub/GitLab/Bitbucket**
```
org:example-corp password OR secret OR apikey OR "BEGIN RSA"
"example.com" filename:.env OR filename:config OR filename:credentials
"example.com" filename:docker-compose OR filename:.gitlab-ci.yml
```

Check: hardcoded AWS keys, S3 bucket names, internal hostnames, Cognito pool IDs, JWT secrets, staging URLs.

**Package registries** — npm/PyPI/Maven metadata may expose internal paths and author emails.

### Infrastructure & Cloud OSINT

- **S3/GCS/Azure blob guessing** from naming conventions in code leaks (passive name validation only)
- **Shodan/Censys** (if authorized and available): pre-scanned banner data — filter by org name or SSL cert CN
- **ASN lookup** via RIPE/ARIN WHOIS for org IP ranges (scope mapping)
- **BGP.he.net** — downstream/upstream AS relationships

### Mobile & Client Artifacts

- APK/IPA decompilation (local analysis): API base URLs, hardcoded keys, certificate pinning config, deep link schemes
- `/.well-known/assetlinks.json`, `apple-app-site-association` — app link paths and package names
- Google Play / App Store descriptions mentioning integrations and subdomains

### Organizational OSINT

- Job postings: tech stack (Kubernetes, Django, Cognito, GraphQL), internal tool names
- SEC filings, press releases: subsidiary domains, acquisitions
- LinkedIn: engineering stack hints (use for skill selection, not social engineering unless in scope)
- WHOIS/RDAP: registrant org, name servers, privacy guard patterns

### Third-Party & Supply Chain

- BuiltWith, Wappalyzer-style fingerprints from archived pages
- JS CDN references in archived HTML: `cdn.example.com`, third-party analytics IDs
- OAuth redirect URIs in public mobile app manifests and GitHub OAuth app registrations
- Slack/Discord webhook URLs in leaked configs (finding — do not invoke)

## Reconnaissance Workflow

### Phase 1: Domain Expansion

1. Identify root domain(s) and related brands from scope document
2. Run passive subdomain enumeration (subfinder `-all -oJ -cs`)
3. Query CT logs (crt.sh) and merge unique hostnames
4. Parse MX/TXT/NS from passive DNS sources
5. Deduplicate and categorize: prod, staging, dev, internal, CDN, third-party SaaS

### Phase 2: URL & Path Harvest

1. Pull Wayback CDX URLs for `*.target.com/*`
2. Filter interesting paths: `/api/`, `/admin`, `/graphql`, `/swagger`, `/actuator`, `/debug`, `/.git`, `/backup`
3. Extract query parameters from archived URLs for later active testing
4. Note file extensions: `.json`, `.xml`, `.sql`, `.bak`, `.old`, `.map`

### Phase 3: Technology & Asset Intel

1. Search GitHub/GitLab for org repos and leaked secrets referencing target
2. Review mobile app artifacts for API endpoints and keys
3. Map CNAME/subdomain takeover candidates (dangling CNAME to unclaimed SaaS)
4. Collect cloud bucket names and Cognito/API identifiers from code
5. Build tech stack hypothesis for skill selection (django, express, aws, graphql, etc.)

### Phase 4: Prioritization Matrix

Rank assets before active validation:

| Signal | Priority |
|--------|----------|
| `admin`, `internal`, `jenkins`, `grafana`, `kibana` in subdomain | High |
| Staging/dev with production data patterns | High |
| Archived API docs, swagger paths | High |
| Leaked credentials or bucket names in GitHub | Critical |
| CDN/static only subdomains | Low |
| Third-party SaaS CNAME (not takeoverable) | Info |

Hand off prioritized host list to `httpx` for live probing and `nuclei`/`ffuf` for active testing.

## Integration with Penthound Tooling

**Recommended pipeline**
```
# 1. Passive subdomain enum
subfinder -d example.com -all -recursive -rl 20 -oJ -cs -o subs.jsonl

# 2. Merge with CT-derived names (manual or script), dedupe

# 3. Active validation (next phase — httpx skill)
httpx -l subs.txt -silent -status-code -title -tech-detect -o live.txt

# 4. Crawl live hosts (katana skill) then scan (nuclei skill)
```

Passive OSINT stops before step 3 unless scope explicitly includes active probing.

## Key Findings to Escalate

- Credentials or API keys in public repos → information_disclosure + immediate validation scope check
- Internal subdomains exposed only in CT logs (`jenkins.internal.example.com`)
- Archived `.git` or backup paths → path_traversal_lfi_rfi / information_disclosure in active phase
- Dangling CNAME for subdomain takeover skill
- S3 bucket names in frontend JS → aws skill for bucket policy testing
- OAuth redirect URIs allowing `localhost` or wildcard → oauth_oidc / open_redirect
- GraphQL/API paths from Wayback → graphql / idor skills in active phase

## Validation Requirements

- Every passive finding cites source: CT log ID, archive timestamp, GitHub repo URL, subfinder source name
- Subdomain list includes discovery source per host (not just a flat list)
- Distinguish confirmed org assets vs third-party/CDN hostnames
- Leaked secrets: verify key format and test minimal read-only validation if in scope (e.g., AWS `GetCallerIdentity`)
- Wayback URLs: note archive date; path may be deprecated — active phase confirms current status
- Do not report CT/Wayback subdomains as "live" until httpx confirms

## False Positives

- CT logs include certificates for unrelated parties sharing a wildcard SAN
- Wayback captures third-party content on shared hosting
- GitHub hits for similarly named projects not affiliated with target org
- Subfinder duplicate subdomains from multiple sources counted as separate assets
- Expired/deleted subdomains still appearing in passive DNS history
- Placeholder API keys (`YOUR_API_KEY_HERE`, `changeme`, `xxx`) in example configs

## Pro Tips

1. Always run subfinder with `-cs -oJ` to preserve source attribution for reporting
2. crt.sh wildcard entries reveal naming patterns — generate candidate subdomains from prefixes (`api`, `staging`, `m`, `mobile`)
3. Wayback `collapse=urlkey` dedupes; remove it when you need every parameterized URL variant
4. GitHub dorks for `filename:.env` should filter by org or unique string from target's JS bundles
5. Job postings mentioning "legacy Django admin" or "Cognito migration" directly inform skill selection
6. Merge passive DNS with CT before active scan — reduces noise and avoids missing shadow IT subdomains
7. Document negative space: providers returning zero results may need API key configuration
8. For fintech/API targets, prioritize archived `/api/v*`, mobile app strings, and Swagger paths

## Summary

Passive OSINT builds the target map before touching production systems. Collect subdomains from CT and passive DNS, harvest URLs from archives, mine code leaks for secrets and cloud assets, then prioritize for active validation with httpx and downstream skills. Cite sources, deduplicate aggressively, and hand off a ranked asset list to the active testing phase.
