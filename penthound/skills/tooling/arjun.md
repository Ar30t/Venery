---
name: arjun
description: Arjun hidden HTTP parameter discovery for GET and POST endpoints with rate-limited agent-safe execution
---

# Arjun CLI Playbook

Official docs:
- https://github.com/s0md3v/Arjun
- https://github.com/s0md3v/Arjun/wiki/Usage

Canonical syntax:
`arjun [flags] -u <url>`

High-signal flags:
- `-u, --url <url>` target URL
- `-m, --method GET|POST|JSON|XML` HTTP method mode
- `-w, --wordlist <file>` custom parameter wordlist
- `-d, --delay <seconds>` delay between requests
- `-t, --threads <n>` concurrent threads (keep low: 2–5)
- `-c, --headers <headers>` custom headers (auth tokens, cookies)
- `--include <params>` always test specific params alongside wordlist
- `--stable` reduce false positives with stability checks
- `--passive` extract params from passive sources (Wayback, Common Crawl) when configured
- `-o, --output <file>` save discovered params
- `-q, --quiet` minimal output

Agent-safe baseline:
```bash
arjun -u "https://target.tld/api/endpoint" -m GET -t 3 -d 0.5 -o /workspace/arjun-params.txt -q
```

Common patterns:
- Authenticated GET discovery:
  `arjun -u "https://target.tld/api/users" -m GET -c "Authorization: Bearer TOKEN" -t 3 -d 0.5 -o arjun-get.txt -q`
- POST JSON body params:
  `arjun -u "https://target.tld/api/search" -m JSON -t 3 -d 0.5 -o arjun-json.txt -q`
- Include known params from JS/source:
  `arjun -u "https://target.tld/profile" --include userId,role,admin -t 3 -o arjun-profile.txt -q`
- Stable mode for noisy endpoints:
  `arjun -u "https://target.tld/api/order" -m POST --stable -t 2 -d 1 -o arjun-order.txt -q`

Critical correctness rules:
- Always rate-limit (`-t 3`, `-d 0.5` or higher) on production targets.
- Pass auth headers/cookies so hidden privileged params are discovered under real session context.
- Feed discovered params into `ffuf`, manual IDOR tests, and mass-assignment checks.
- Arjun finds **parameter names**, not vulnerabilities — validate each param for auth bypass, injection, and logic flaws.

Integration workflow:
1. Run `katana`/`httpx` to build endpoint list.
2. Arjun on high-value endpoints (account, payment, admin, export).
3. Merge results with OpenAPI specs and JS-mined param names.
4. Test discovered params with role matrix (user A vs user B vs admin).

Failure recovery:
- If too many false positives, enable `--stable` or reduce wordlist size.
- If blocked by WAF, increase `-d` delay and lower `-t`.
- If JSON mode fails, retry `-m POST` with form encoding.

If uncertain, query web_search with:
`site:github.com/s0md3v/Arjun arjun flags`
