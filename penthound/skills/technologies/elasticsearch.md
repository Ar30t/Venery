---
name: elasticsearch
description: Elasticsearch/OpenSearch security testing for unauthenticated exposure, query injection, scripting RCE, and data leakage
---

# Elasticsearch / OpenSearch

Security testing for Elasticsearch, OpenSearch, and the broader ELK/Kibana stack. These clusters frequently sit exposed without authentication, holding logs and PII, and offer scripting and query surfaces that lead to data theft and occasionally RCE. Focus on exposure, query/scripting injection, and Kibana exposure.

## Attack Surface

**Service**
- Default port 9200 (HTTP REST), 9300 (transport), Kibana 5601
- Security: X-Pack/OpenSearch Security (auth, RBAC, TLS) — often disabled in older/self-hosted setups
- Indices, mappings, `_search`, `_sql`, scripting (Painless/Groovy legacy)

**Application Layer**
- Search endpoints building Query DSL from user input
- `query_string`/`simple_query_string` exposing Lucene syntax to users

## High-Value Targets

- Unauthenticated cluster exposing all indices (logs, PII, secrets)
- Scripting enabled (legacy Groovy/MVEL sandbox escapes → RCE)
- Kibana exposed without auth (data access, historic RCE CVEs)
- Search endpoints reflecting Query DSL / Lucene operators

## Reconnaissance

```
GET http://<target>:9200/                 # version/cluster info if unauth
GET http://<target>:9200/_cat/indices?v   # list indices
GET http://<target>:9200/_cluster/health
GET http://<target>:9200/<index>/_search?q=*&size=1
GET http://<target>:5601/                  # Kibana
```
- nmap: `-p 9200,9300,5601 --script elasticsearch-info`
- `security_exception` indicates auth is enabled; otherwise likely open
- Source-aware: grep for `query_string`, raw DSL built from input, script fields, connection strings

## Key Vulnerabilities

### Unauthenticated / Misconfigured Exposure

- No auth and bound publicly → read all indices, modify/delete data
- Default/weak credentials; over-broad roles
- Snapshot repositories accessible (`_snapshot`) enabling data exfiltration or SSRF (S3/HTTP repos)
- Ransom/"meow"-wiped indices indicate prior exposure

### Query / Lucene Injection

- User input concatenated into Query DSL or `query_string`
- Lucene operator abuse: `*`, `?`, boolean `OR`/`AND`, field-scoping `field:value`
- Cross-field disclosure: inject `_id`, `_index`, or other fields to read beyond intended scope
- `_search` with attacker-controlled `query`/`filter` → IDOR/data leak (load skill `idor`)

### Scripting RCE

- Legacy dynamic scripting (Groovy/MVEL) sandbox escapes → RCE (pre-1.x/2.x CVEs)
- Painless is sandboxed but resource abuse / DoS possible
- `script` fields/queries reachable from user input

### SSRF & Snapshot Abuse

- URL/HTTP snapshot repos, `_reindex` from remote, watcher HTTP actions → SSRF (load skill `ssrf`)
- Reach internal services via cluster-initiated requests

### Information Disclosure & DoS

- Verbose errors revealing mappings/fields/version
- Expensive aggregations/wildcard queries → DoS
- `_cat`/`_nodes` exposing infra details

### Kibana

- Unauthenticated Kibana → full data access; saved objects, dashboards
- Historic Kibana RCE (e.g., Timelion prototype pollution CVE-2019-7609)

## Testing Methodology

1. **Probe** - Hit `/`, `/_cat/indices`, `/_cluster/health`; check Kibana on 5601
2. **Auth check** - Determine if security is enabled; test default creds
3. **Enumerate data** - List indices; sample sensitive ones (read-only)
4. **Query injection** - Inject Lucene operators / extra fields into search endpoints
5. **Scripting** - Identify version; test scripting reachability (legacy RCE, Painless DoS)
6. **SSRF/snapshot** - Snapshot/reindex/watcher to internal targets (authorized)
7. **Kibana** - Auth state and version-specific CVEs

## Validation

1. For exposure, list indices and a redacted sample proving unauthenticated read
2. For injection, show cross-scope/field data via crafted query
3. For RCE/SSRF, provide OAST/controlled proof tied to the cluster
4. Document version, auth state, endpoint, and payloads

## False Positives

- Security plugin enabled with RBAC and TLS (auth required)
- Search APIs that parameterize/validate and scope by user
- Painless-only scripting (sandboxed) with no RCE
- Snapshot repos restricted/disabled
- Generic errors revealing nothing exploitable

## Impact

- Mass disclosure of logs/PII/secrets from exposed clusters
- Data tampering/deletion; cross-user data leakage via query injection
- RCE on legacy scripting; SSRF via snapshot/reindex/watcher
- Full data access via exposed Kibana

## Pro Tips

1. `/_cat/indices` is the fastest exposure check — open clusters reveal everything
2. Snapshot repos and `_reindex from remote` are underrated SSRF/exfil vectors
3. `query_string`/`simple_query_string` hand Lucene syntax to users — test operator/field injection
4. Identify the version: legacy Groovy scripting means likely RCE CVEs
5. Kibana on 5601 without auth is often a free data dump; check version CVEs
6. Errors leak mappings/fields useful for crafting precise queries
7. Pair with `ssrf` and `idor` for chaining

## Summary

Elasticsearch/OpenSearch clusters concentrate sensitive data behind frequently-disabled security and expose powerful query, scripting, and snapshot features. Enable authentication, RBAC, and TLS; restrict network access; parameterize and scope search queries; and disable dangerous scripting and remote snapshot/reindex sources.
