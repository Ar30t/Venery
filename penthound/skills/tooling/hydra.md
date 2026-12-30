---
name: hydra
description: Exact THC-Hydra command structure for protocol brute forcing with bounded, authorized credential testing.
---

# THC-Hydra CLI Playbook

Official docs:
- https://github.com/vanhauser-thc/thc-hydra

Canonical syntax:
`hydra [login/pass options] [target] <protocol> [module-options]`

Purpose: parallelized credential brute force / password spraying across many protocols (ssh, ftp, http-form, smb, rdp, etc.). Only use against systems you are explicitly authorized to test.

High-signal flags:
- `-l <user>` single login; `-L <file>` login list
- `-p <pass>` single password; `-P <file>` password list
- `-C <file>` combined `user:pass` list (overrides -L/-P)
- `-e nsr` try null (n), same-as-login (s), reversed (r)
- `-t <n>` parallel tasks (connections); default 16
- `-w <s>` wait/timeout per attempt; `-W <s>` wait between attempts
- `-f` stop after first valid pair (per host); `-F` stop globally
- `-s <port>` non-default port; `-S` SSL
- `-o <file>` output; `-b <format>` output format (`json`/`jsonv1`/`text`)
- `-V` / `-vV` verbose (show each attempt)
- `-M <file>` targets file for multiple hosts
- `-x <min:max:charset>` generate passwords (use sparingly)

Agent-safe baseline (authorized, rate-limited):
`hydra -L users.txt -P passwords.txt -t 4 -w 5 -f -o hydra.json -b json ssh://target.tld`

Common patterns:
- SSH:
  `hydra -l admin -P pass.txt -t 4 -f ssh://target.tld`
- FTP:
  `hydra -L users.txt -P pass.txt -f ftp://target.tld`
- HTTP POST form (note the `:` fields = path:body:failure-string):
  `hydra -L users.txt -P pass.txt target.tld http-post-form "/login:user=^USER^&pass=^PASS^:Invalid credentials" -t 4 -f`
- HTTP basic auth:
  `hydra -L users.txt -P pass.txt target.tld http-get /admin`
- Password spray (one password, many users):
  `hydra -L users.txt -p 'Winter2025!' -t 4 -W 30 ssh://target.tld`
- Multiple hosts:
  `hydra -L users.txt -P pass.txt -M targets.txt ssh`

http-form module syntax:
`"<path>:<request-body-with-^USER^-^PASS^>:<F=failure-string | S=success-string>"`
- Add `:H=Header: value` for custom headers; `:C=/login` to grab a CSRF cookie/token path.

Critical correctness rules:
- Confirm explicit authorization and scope before any brute force; this is intrusive and can lock accounts.
- Keep `-t` low (2-4) and add `-W` to respect lockout/rate-limit policies.
- For http-form, get the failure/success string EXACTLY right or all results are wrong.
- Use `-f` to stop on first success and minimize noise; `-o -b json` for parseable output.

Usage rules:
- Prefer targeted spraying (`-p` one password across `-L` users) over deep brute force to avoid lockouts.
- Verify any hit manually before reporting.
- Account for CSRF tokens/cookies in http-form (`:C=` and `:H=`).

Failure recovery:
- If every attempt "succeeds" or "fails", your failure/success condition string is wrong — fix it.
- If connections drop, lower `-t`, raise `-w`, add `-W`.
- If accounts lock, switch to slow spraying with long `-W` and few attempts.

For methodology and where brute force fits, load skills `mfa_bypass`, `account_takeover`, `api_rate_limit_bypass`.

If uncertain, query web_search with:
`site:github.com vanhauser-thc/thc-hydra <protocol> module`
