---
name: nikto
description: Exact Nikto command structure, tuning, and bounded web server misconfiguration scanning controls.
---

# Nikto CLI Playbook

Official docs:
- https://github.com/sullo/nikto
- https://github.com/sullo/nikto/wiki

Canonical syntax:
`nikto -h <target> [options]`

High-signal flags:
- `-h, -host <host|file|url>` target host, URL, or file of hosts
- `-p, -port <n[,n]>` port(s)
- `-ssl` force SSL; `-nossl` disable
- `-Tuning <x>` test categories (e.g., `1`=interesting files, `2`=misconfig, `3`=info disclosure, `4`=injection, `9`=SQLi, `b`=identification; `x` excludes a category)
- `-Plugins <list>` run specific plugins
- `-useragent <ua>` custom UA
- `-id <user:pass>` HTTP basic auth
- `-vhost <host>` set Host header for virtual hosts
- `-maxtime <Ns/Nm>` cap scan duration
- `-Pause <s>` delay between requests
- `-timeout <s>` request timeout
- `-followredirects` follow 3xx
- `-Format <csv|json|xml|txt|htm>` and `-o <file>` output
- `-ask no` non-interactive; `-nointeractive` disable prompts
- `-useproxy <proxy>` route via proxy (e.g., Burp)

Agent-safe baseline for automation:
`nikto -h https://target.tld -Tuning 123b -maxtime 10m -timeout 10 -Format json -o nikto.json -ask no -nointeractive`

Common patterns:
- Basic single host:
  `nikto -h https://target.tld -Format json -o nikto.json -ask no`
- Specific ports:
  `nikto -h target.tld -p 80,443,8080 -Format json -o nikto.json`
- Misconfig + info disclosure only (quieter):
  `nikto -h https://target.tld -Tuning 23 -Pause 1 -maxtime 5m -Format txt -o nikto.txt`
- Virtual host:
  `nikto -h https://1.2.3.4 -vhost app.target.tld -Format json -o nikto.json`
- Through Burp proxy:
  `nikto -h https://target.tld -useproxy http://127.0.0.1:8080 -ask no`

Critical correctness rules:
- Nikto is noisy and signature-based; scope with `-Tuning` and bound with `-maxtime`.
- Use `-Format json -o <file>` for parseable automation output.
- Set `-Pause`/`-timeout` for fragile or rate-limited targets.
- Use `-vhost` when multiple sites share an IP.

Usage rules:
- Treat findings as leads to verify, not confirmed vulnerabilities (high false-positive rate).
- Exclude noisy categories with `-Tuning x<cat>` when triaging.
- Prefer non-interactive flags (`-ask no -nointeractive`) for automation.

Failure recovery:
- If the scan is too slow, lower scope via `-Tuning`, set `-maxtime`, and reduce ports.
- If blocked by WAF, slow down with `-Pause` and randomize `-useragent`.
- If SSL errors occur, try `-ssl`/`-nossl` explicitly.

If uncertain, query web_search with:
`site:github.com sullo/nikto wiki <option>`
