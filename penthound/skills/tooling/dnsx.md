---
name: dnsx
description: Exact dnsx command structure for fast DNS resolution, record queries, and bounded brute-forcing.
---

# dnsx CLI Playbook

Official docs:
- https://docs.projectdiscovery.io/tools/dnsx
- https://github.com/projectdiscovery/dnsx

Canonical syntax:
`dnsx [flags]` (reads hosts from stdin or `-l`)

Purpose: fast, multi-resolver DNS toolkit to resolve/validate subdomains, query record types, and brute-force with wordlists.

High-signal flags:
- `-l, -list <file>` input hosts; or pipe via stdin
- `-d, -domain <domain>` domain(s) for brute force; `-w, -wordlist <file>`
- `-r, -resolver <file|list>` custom resolvers
- Record types: `-a -aaaa -cname -ns -txt -mx -ptr -soa -axfr -caa`
- `-recon` query all common record types
- `-resp` / `-resp-only` show/only resolved values
- `-rcode <noerror,nxdomain,...>` filter by response code
- `-cdn` flag CDN-hosted IPs; `-asn` add ASN info
- `-t, -threads <n>` concurrency
- `-rl, -rate-limit <n>` queries per second cap
- `-retry <n>` retries per query
- `-o <file>` output; `-j, -json` JSON output
- `-silent` results only

Agent-safe baseline for automation:
`dnsx -l subs.txt -a -resp -rl 200 -t 50 -retry 2 -silent -json -o dnsx.json`

Common patterns:
- Resolve a list of subdomains (validate which are live):
  `cat subs.txt | dnsx -silent -a -resp-only -o resolved.txt`
- Subdomain brute force:
  `dnsx -d target.tld -w subdomains.txt -a -resp -rl 200 -silent -o brute.txt`
- Full record recon:
  `echo target.tld | dnsx -recon -json -o records.json`
- Find CNAMEs (subdomain takeover leads):
  `cat subs.txt | dnsx -cname -resp -silent -o cnames.txt`
- Zone transfer attempt:
  `echo target.tld | dnsx -ns -axfr -silent`
- Tag CDN IPs and add ASN:
  `cat resolved.txt | dnsx -a -cdn -asn -json -o enriched.json`

Critical correctness rules:
- Supply reliable `-r` resolvers for accurate, fast results; public resolver lists vary in quality.
- Keep `-rl`/`-t` explicit to avoid hammering resolvers and tripping rate limits.
- Use `-json -o <file>` for parseable automation output.
- Use `-resp-only` to emit just validated names/values for piping.

Usage rules:
- Run after passive enumeration (`subfinder`/`amass`) to confirm which names resolve.
- Use `-cname` output to feed subdomain-takeover checks (load skill `subdomain_takeover`).
- Pipe resolved hosts into `httpx` for service probing.

Failure recovery:
- If results are inconsistent, swap in fresh `-r` resolvers and raise `-retry`.
- If throttled, lower `-rl` and `-t`.
- If brute force is empty, verify wildcard DNS handling and try a larger wordlist.

For methodology, load skill `active_recon`; for follow-on probing, `httpx`.

If uncertain, query web_search with:
`site:docs.projectdiscovery.io dnsx <flag>`
