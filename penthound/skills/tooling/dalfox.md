---
name: dalfox
description: Exact Dalfox command structure, scan modes, parameter mining, and bounded XSS scanning controls.
---

# Dalfox CLI Playbook

Official docs:
- https://github.com/hahwul/dalfox
- https://dalfox.hahwul.com/

Canonical syntax:
`dalfox [mode] [target] [flags]`

Modes:
- `url <url>` single URL
- `file <file>` list of URLs (one per line)
- `pipe` read targets from stdin
- `sxss <url>` stored XSS verification mode
- `payload` payload/encoder utilities

High-signal flags:
- `-b, --blind <oast-url>` blind XSS callback host (Interactsh/your collaborator)
- `--custom-payload <file>` custom payload list
- `-p, --param <name>` test only specific parameter(s)
- `--mining-dict` / `--mining-dom` enable/keep dictionary and DOM parameter mining
- `--remote-payloads <portswigger,payloadbox>` fetch community payloads
- `-H, --header <h>` add header; `-C, --cookie <c>` cookie
- `-d, --data <body>` POST body; `-X, --method <m>` method
- `--delay <ms>` per-request delay; `--worker <n>` concurrency
- `--timeout <s>` request timeout
- `--follow-redirects` follow 3xx
- `--waf-evasion` enable WAF evasion tweaks
- `--skip-bav` skip basic-other-vuln checks (faster, XSS-only)
- `-o <file>` output; `--format <plain|json>`; `--silence` reduce noise
- `--only-poc <g,r,v>` filter PoC output (grep/reflected/verified)

Agent-safe baseline for automation:
`dalfox url "https://target.tld/path?q=1" -b https://oast.example --worker 20 --delay 50 --timeout 10 --format json -o dalfox.json --silence`

Common patterns:
- Single URL with mining + blind:
  `dalfox url "https://target.tld/?q=test" -b https://oast.example --format json -o out.json`
- List-driven scan from pipe:
  `cat urls.txt | dalfox pipe -b https://oast.example --worker 30 --delay 50 --format json -o dalfox.json --silence`
- Specific parameter only:
  `dalfox url "https://target.tld/search?q=1&page=2" -p q --format json`
- POST body testing:
  `dalfox url "https://target.tld/login" -X POST -d "user=a&q=b" --format json`
- Stored XSS verification:
  `dalfox sxss "https://target.tld/profile" -d "bio=DALFOX" --trigger "https://target.tld/profile/view"`
- WAF evasion run:
  `dalfox url "https://target.tld/?q=1" --waf-evasion --remote-payloads portswigger,payloadbox`

Critical correctness rules:
- Always provide context (`-H`/`-C`/authenticated session) for app endpoints behind login.
- Use `-b` for blind XSS; without it, blind sinks go undetected.
- Keep `--worker` and `--delay` explicit for predictable load.
- Use `--format json -o <file>` for automation and reliable parsing.

Usage rules:
- Prefer `-p` to scope parameters when you already know the injectable ones.
- Use `--only-poc verified` to reduce false positives in triage.
- Reduce `--worker`/raise `--delay` against rate-limited or fragile targets.

Failure recovery:
- If reflected but not verified, re-run with `--remote-payloads` and `--waf-evasion`.
- If timeouts dominate, raise `--timeout` and lower `--worker`.
- If no params found, enable mining (`--mining-dict`, `--mining-dom`) or supply `-p`.

For exploitation depth (contexts, bypasses, validation), load skill `xss`.

If uncertain, query web_search with:
`site:github.com hahwul/dalfox <flag>`
