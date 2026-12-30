---
name: amass
description: Exact OWASP Amass command structure, subcommands, scope control, and bounded enumeration settings.
---

# Amass CLI Playbook

Official docs:
- https://github.com/owasp-amass/amass
- https://github.com/owasp-amass/amass/blob/master/doc/user_guide.md

Canonical syntax:
`amass <subcommand> [flags]`

Subcommands:
- `enum` DNS enumeration (passive + active)
- `intel` collect intelligence (ASNs, orgs, root domains)
- `db` query the local results graph database
- `viz` visualize results (d3/dot/etc.)

High-signal `enum` flags:
- `-d <domain>` target domain (repeatable); `-df <file>` domains file
- `-passive` passive-only (no active resolution) — quiet/fast
- `-active` enable active (zone transfers, cert grabbing)
- `-brute` brute-force subdomains; `-w <wordlist>` wordlist
- `-src` show data sources per result
- `-ip` / `-ipv4` / `-ipv6` include resolved IPs
- `-config <file>` config with API keys (boosts passive results)
- `-rf <file>` resolvers file; `-r <resolver>` resolver(s)
- `-max-dns-queries <n>` rate cap for active resolution
- `-timeout <min>` overall enumeration time budget
- `-o <file>` text output; `-json <file>` JSON output; `-dir <path>` data dir

High-signal `intel` flags:
- `-d <domain>` / `-org <name>` / `-asn <n>` / `-cidr <cidr>`
- `-whois` reverse WHOIS for related domains

Agent-safe baseline for automation:
`amass enum -passive -d target.tld -timeout 15 -json amass.json -o amass.txt`

Common patterns:
- Passive enumeration (recommended default):
  `amass enum -passive -d target.tld -src -json amass.json`
- Active + brute (louder, more coverage):
  `amass enum -active -brute -w subdomains.txt -d target.tld -max-dns-queries 10000 -json amass.json`
- With API keys config:
  `amass enum -passive -d target.tld -config ~/.config/amass/config.ini -json amass.json`
- Intel to find root domains by org:
  `amass intel -org "Target Inc" -whois`
- Query stored results:
  `amass db -names -d target.tld -dir ./amass-data`

Critical correctness rules:
- Default to `-passive` for stealth and to avoid touching the target; use `-active`/`-brute` only when authorized and needed.
- Provide a `-config` with API keys to dramatically improve passive coverage.
- Bound active runs with `-timeout` and `-max-dns-queries`.
- Use `-json` for structured automation output.

Usage rules:
- Feed Amass output into resolution/probing tools (`dnsx`, `httpx`) rather than treating names as live.
- Keep `-dir` consistent to reuse and query the results graph.
- Use `-rf` with reliable resolvers for accurate active enumeration.

Failure recovery:
- If passive yields little, add API keys via `-config` or enable `-active -brute`.
- If active resolution is slow/blocked, lower `-max-dns-queries` and supply fresh `-rf` resolvers.
- If results seem stale, clear/rotate `-dir` or re-run enumeration.

For turning discovered hosts into validated targets, load skills `subfinder`, `dnsx`, `httpx`; for methodology, `active_recon`.

If uncertain, query web_search with:
`site:github.com owasp-amass/amass user_guide <flag>`
