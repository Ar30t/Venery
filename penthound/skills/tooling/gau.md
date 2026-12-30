---
name: gau
description: Exact gau (getallurls) command structure for historical URL collection from archives, plus bounded filtering.
---

# gau (getallurls) CLI Playbook

Official docs:
- https://github.com/lc/gau

Canonical syntax:
`gau [domains...] [flags]` or `echo target.tld | gau [flags]`

Purpose: pull known URLs for a domain from the Wayback Machine, Common Crawl, OTX, and URLScan to seed content discovery and parameter analysis.

High-signal flags:
- `--threads <n>` concurrency
- `--providers <wayback,commoncrawl,otx,urlscan>` choose sources
- `--subs` include subdomains
- `--fp` fetch the page and parse for more (slower)
- `--from <YYYYMM>` / `--to <YYYYMM>` date range
- `--blacklist <ext,ext>` skip extensions (e.g., `png,jpg,css,woff`)
- `--mc <codes>` / `--fc <codes>` match/filter by status (requires fetching)
- `--o <file>` output file
- `--json` JSON output
- `--retries <n>` request retries
- `--timeout <s>` per-request timeout
- `--proxy <url>` route via proxy

Agent-safe baseline for automation:
`echo target.tld | gau --subs --threads 5 --blacklist png,jpg,jpeg,gif,css,woff,woff2,svg,ico --o gau.txt`

Common patterns:
- Single domain with subdomains:
  `gau --subs target.tld --o gau.txt`
- Multiple domains from file:
  `cat domains.txt | gau --threads 10 --o gau_all.txt`
- Specific providers and date range:
  `echo target.tld | gau --providers wayback,commoncrawl --from 202301 --to 202506 --o gau.txt`
- JSON output for parsing:
  `echo target.tld | gau --subs --json --o gau.json`
- Pipe into URL processing (extract params):
  `echo target.tld | gau --subs | grep '=' | sort -u > params.txt`

Critical correctness rules:
- These are HISTORICAL/known URLs, not confirmed-live; resolve/probe with `httpx` before treating as targets.
- Use `--blacklist` to drop static assets and keep output actionable.
- Keep `--threads` modest; archive providers rate-limit.
- Use `--o`/`--json` for stable automation output.

Usage rules:
- Combine with `katana`/`gau`/`waybackurls` outputs and dedupe (`sort -u`).
- Feed parameterized URLs into `arjun`/`dalfox`/`nuclei` for testing.
- Add `--subs` for broader coverage when scope allows.

Failure recovery:
- If output is empty, try additional `--providers` and remove date filters.
- If rate-limited, lower `--threads`, add `--retries`, and increase `--timeout`.
- If too noisy, tighten `--blacklist` and grep for parameters/interesting paths.

For what to do with discovered URLs, load skills `content_discovery`, `httpx`, `katana`, `arjun`.

If uncertain, query web_search with:
`site:github.com lc/gau <flag>`
