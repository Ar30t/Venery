---
name: active_recon
description: Active reconnaissance methodology for subdomain resolution, port/service discovery, and live host probing
---

# Active Reconnaissance

Active recon turns passive intelligence into a validated, prioritized attack surface by resolving names, scanning ports/services, and probing live hosts. Unlike passive OSINT, it sends traffic to the target, so scope and rate control matter. This skill is methodology; pair it with tooling skills for exact commands.

## Goals

- Convert discovered names into resolving, live hosts
- Map open ports and running services with versions
- Identify web apps, technologies, and entry points worth deep testing
- Prioritize the surface (auth panels, APIs, admin, dev/staging, unusual ports)

## Workflow

```mermaid
flowchart LR
  passive[Passive OSINT / subdomains] --> resolve[DNS resolution: dnsx]
  resolve --> ports[Port scan: naabu/nmap]
  ports --> services[Service/version detection]
  services --> web[Web probing: httpx]
  web --> content[Content discovery + crawling]
  content --> prioritize[Prioritize targets]
```

## Phases

### 1. Subdomain Resolution

- Take passive subdomains (load skills `subfinder`, `amass`, `passive_osint`)
- Resolve and validate with `dnsx` (load skill `dnsx`); drop dead names
- Capture CNAMEs for subdomain-takeover leads (load skill `subdomain_takeover`)
- Flag CDN/WAF-fronted IPs vs direct origins (load skill `cloudflare`)

### 2. Port & Service Discovery

- Fast port sweep across resolved IPs with `naabu` (load skill `naabu`)
- Service/version detection and scripts with `nmap` (load skill `nmap`)
- Note non-web services (databases, message brokers, admin ports) for targeted skills (`redis`, `mongodb`, `elasticsearch`, `mqtt`, `amqp`)
- Watch for management/CI ports (Jenkins 8080, K8s 6443/10250)

### 3. Web Host Probing

- Probe HTTP(S) with `httpx` (load skill `httpx`): status, title, tech, TLS, CDN, redirects
- Group by application; identify shared frameworks (load relevant `frameworks` skills)
- Capture screenshots/titles to triage quickly
- Detect interesting tech (GraphQL, WebSocket, SSO) for protocol/tech skills

### 4. Content & Endpoint Discovery

- Crawl with `katana` (load skill `katana`); pull historical URLs with `gau` (load skill `gau`)
- Brute force paths with `ffuf`/`feroxbuster` (load skills `ffuf`, `feroxbuster`)
- Mine parameters with `arjun` (load skill `arjun`)
- Methodology: load skill `content_discovery`

### 5. Baseline Vulnerability Sweep

- Run a scoped `nuclei` pass for known issues/misconfig (load skill `nuclei`)
- Triage findings as leads to verify, not conclusions

## Scope & Safety Controls

- Confirm authorization and in-scope ranges/domains before sending traffic
- Set explicit rate limits and concurrency on every tool
- Avoid destructive scripts and brute force on production unless authorized
- Respect maintenance windows; prefer off-peak for noisy scans
- Keep dev/staging discoveries flagged (often weaker, higher value)

## Prioritization (what to test first)

1. Authentication and admin panels, SSO/OAuth endpoints
2. APIs (REST/GraphQL), upload and import features
3. Dev/staging/QA hosts and exposed infra (DBs, CI, dashboards)
4. Unusual ports and legacy services with version-known CVEs
5. Origin servers behind CDNs (load skill `cloudflare`)

## Output

- A deduplicated list of live hosts with ports, services, and tech
- Web app inventory with entry points and frameworks identified
- A ranked target list feeding the deep-testing phase
- Notable infra (DBs, brokers, CI) mapped to the right specialized skills

## Pro Tips

1. Always resolve before scanning — testing dead names wastes time and triggers noise
2. Distinguish CDN IPs from origins early; finding the origin can bypass the WAF
3. Non-web services on open ports are frequently the highest-impact findings
4. Feed each tool's output into the next (subdomains → resolve → ports → probe → crawl)
5. Tag dev/staging hosts; they often expose what prod hides
6. Keep rate limits explicit and conservative to stay reliable and in-scope
7. Recon is iterative — new endpoints reveal new names and parameters; loop back

## Summary

Active reconnaissance validates and structures the attack surface: resolve names, scan ports/services, probe live web hosts, and discover content, then prioritize. Stay in scope with explicit rate control, and route each discovered service to the specialized skill that tests it best.
