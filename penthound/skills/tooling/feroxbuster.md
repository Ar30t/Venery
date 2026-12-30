---
name: feroxbuster
description: Exact feroxbuster command structure for recursive content discovery with bounded rate and filtering controls.
---

# feroxbuster CLI Playbook

Official docs:
- https://github.com/epi052/feroxbuster
- https://epi052.github.io/feroxbuster-docs/docs/

Canonical syntax:
`feroxbuster -u <url> [flags]`

Purpose: fast, recursive directory/file brute forcing for content discovery.

High-signal flags:
- `-u, --url <url>` target (repeatable); `--stdin` read URLs from stdin
- `-w, --wordlist <file>` wordlist
- `-x, --extensions <ext,...>` extensions (e.g., `php,html,js,bak`)
- `-t, --threads <n>` concurrency
- `--rate-limit <n>` requests/second cap
- `-d, --depth <n>` max recursion depth (`0` = unlimited)
- `-r, --redirects` follow redirects
- `-k, --insecure` skip TLS verification
- `-s, --status-codes <list>` / `-C, --filter-status <list>` include/exclude codes
- `-S, --filter-size <list>` / `-N, --filter-lines` / `-W, --filter-words` filter by response shape
- `--filter-regex <re>` filter by body regex
- `-H, --headers <h>` / `-b, --cookies <c>` / `-a, --user-agent <ua>`
- `--scan-limit <n>` max concurrent directory scans
- `-o, --output <file>` text; `--json` JSON lines; `--silent`
- `--dont-scan <re>` exclude paths from recursion
- `--time-limit <Ns/Nm>` overall cap

Agent-safe baseline for automation:
`feroxbuster -u https://target.tld -w wordlist.txt -x php,html,js -t 50 --rate-limit 100 -d 2 -C 404 --time-limit 15m --json -o ferox.json --silent`

Common patterns:
- Basic recursive scan:
  `feroxbuster -u https://target.tld -w common.txt -o ferox.txt`
- With extensions and depth cap:
  `feroxbuster -u https://target.tld -w raft-medium.txt -x php,bak,old,zip -d 2 -o ferox.txt`
- Authenticated scan:
  `feroxbuster -u https://target.tld -w wordlist.txt -H "Authorization: Bearer T" -b "session=..." -o ferox.txt`
- Filter noise (size/regex):
  `feroxbuster -u https://target.tld -w wordlist.txt -S 1234 --filter-regex "Not Found" -o ferox.txt`
- From stdin (multiple hosts):
  `cat live_hosts.txt | feroxbuster --stdin -w wordlist.txt --rate-limit 50 -o ferox.txt`

Critical correctness rules:
- Always cap depth (`-d`) and/or `--time-limit`; unbounded recursion explodes request counts.
- Set `--rate-limit` and `-t` explicitly for predictable, polite load.
- Filter soft-404s with `-C`/`-S`/`--filter-regex` to avoid false positives.
- Use `--json -o <file>` for automation parsing.

Usage rules:
- Pick the wordlist to match the target (raft/seclists; tech-specific extensions).
- Use `--dont-scan` to skip logout/destructive paths.
- Provide auth headers/cookies for protected areas.

Failure recovery:
- If flooded with soft-404s, identify their size/wordcount and filter with `-S`/`-W`.
- If blocked/rate-limited, lower `--rate-limit` and `-t`, rotate `-a` user-agent.
- If scans run too long, set `--time-limit` and reduce `-d`/`--scan-limit`.

For methodology and wordlist selection, load skill `content_discovery`; alternative tooling, `ffuf`.

If uncertain, query web_search with:
`site:epi052.github.io feroxbuster-docs <flag>`
