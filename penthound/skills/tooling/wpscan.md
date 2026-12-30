---
name: wpscan
description: WordPress vulnerability and plugin enumeration with WPScan CLI (Kali package) and Nuclei fallback
---

# WPScan CLI Playbook

Official docs:
- https://github.com/wpscan/wpscan
- https://wpscan.com/wordpress-security-scanner-api

Pre-installed in the Penthound sandbox via Kali (`apt install wpscan`). If unavailable, use the Nuclei WordPress fallback below.

Canonical syntax:
`wpscan --url <target> [flags]`

High-signal flags:
- `--url <url>` WordPress site URL
- `--api-token <token>` WPScan vulnerability API token (recommended for CVE data)
- `--enumerate vp,vt,tt,u,m` plugins, themes, timthumbs, users, media
- `--plugins-detection aggressive|passive|mixed` plugin discovery mode
- `--random-user-agent` reduce blocking
- `--throttle <ms>` delay between requests
- `--max-threads <n>` keep low (1–5) in agent scans
- `--passwords <file>` password attack (only when explicitly authorized)
- `-f json` JSON output
- `-o <file>` output file
- `--force` scan even if WordPress not detected

Agent-safe enumeration baseline:
```bash
wpscan --url https://target.tld \
  --enumerate vp,vt,u \
  --plugins-detection passive \
  --random-user-agent \
  --throttle 500 \
  --max-threads 2 \
  -f json -o /workspace/wpscan.json
```

Common patterns:
- Passive plugin/theme enum:
  `wpscan --url https://target.tld --enumerate vp,vt --plugins-detection passive --throttle 500 -f json -o wpscan.json`
- User enumeration:
  `wpscan --url https://target.tld --enumerate u --throttle 500 -f json -o wpscan-users.json`
- With API token for CVE correlation:
  `wpscan --url https://target.tld --api-token "$WPSCAN_API_TOKEN" --enumerate vp,vt -f json -o wpscan-cve.json`

## Nuclei fallback

When WPScan is blocked or unsuitable, use Nuclei WordPress templates:
```bash
nuclei -u https://target.tld -tags wordpress -s critical,high,medium \
  -rl 30 -c 10 -timeout 10 -silent -j -o nuclei-wordpress.jsonl
```

Additional WordPress recon without WPScan:
- `httpx -u https://target.tld -path /wp-login.php,/wp-json/,/xmlrpc.php -status-code -title`
- `ffuf -u https://target.tld/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc 200,301,302 -fc 404`

Critical correctness rules:
- Confirm WordPress fingerprint before deep scanning (`/wp-content/`, `/wp-includes/`, `X-Powered-By`, meta generator).
- Use `--throttle` and low thread counts — WordPress sites often have aggressive rate limiting.
- Plugin CVE findings require version confirmation; passive detection may miss custom forks.
- Do not run password attacks unless brute force is explicitly in scope.

High-value targets:
- `/wp-admin/`, `/wp-login.php`, `/xmlrpc.php` (SSRF/brute amplification)
- `/wp-json/wp/v2/users` user disclosure
- Upload paths, backup plugins (`updraftplus`, `all-in-one-wp-migration`)
- `admin-ajax.php` unauthenticated actions
- REST API custom post types with weak auth

Failure recovery:
- If blocked, increase `--throttle` and use `--random-user-agent`.
- If JSON parse fails, check for HTML error pages from WAF.
- Fall back to Nuclei `-tags wordpress` and manual plugin path fuzzing.

If uncertain, query web_search with:
`site:github.com/wpscan/wpscan enumerate flags`
