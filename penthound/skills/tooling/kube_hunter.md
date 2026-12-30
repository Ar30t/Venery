---
name: kube_hunter
description: Exact kube-hunter command structure for Kubernetes attack-surface scanning with bounded, scoped runs.
---

# kube-hunter CLI Playbook

Official docs:
- https://github.com/aquasecurity/kube-hunter

Canonical syntax:
`kube-hunter [flags]` (or via Docker / in-cluster pod)

Purpose: probe Kubernetes clusters for exposed/weak components (kubelet, API server, etcd, dashboard, metadata) from an attacker's perspective. Active mode can be intrusive — only with authorization.

High-signal flags:
- `--remote <host>` scan a specific remote host/IP
- `--cidr <cidr>` scan an IP range
- `--interface` scan on all local network interfaces
- `--pod` run from inside a pod (in-cluster perspective, uses SA token)
- `--k8s-auto-discover-nodes` enumerate nodes (needs cluster access)
- `--active` enable active (exploitation) tests — intrusive
- `--report <plain|json|yaml>` output format
- `--log <level>` logging verbosity
- `--mapping` only map the attack surface (no vuln tests)
- `--quick` faster, lighter scan
- `--list` list available tests/hunters

Agent-safe baseline (passive, authorized):
`kube-hunter --remote <api-or-node-ip> --report json`

Common patterns:
- Remote passive scan of a node/API:
  `kube-hunter --remote 10.0.0.10 --report json`
- Scan a network range:
  `kube-hunter --cidr 10.0.0.0/24 --report json`
- In-cluster (from a deployed pod) perspective:
  `kube-hunter --pod --report json`
- Active mode (intrusive, authorized only):
  `kube-hunter --remote 10.0.0.10 --active --report json`
- Attack-surface mapping only:
  `kube-hunter --remote 10.0.0.10 --mapping --report json`
- Via Docker:
  `docker run -it --rm --network host aquasec/kube-hunter --remote <ip> --report json`

Critical correctness rules:
- Default to passive; use `--active` only with explicit authorization (it attempts exploitation).
- Scope tightly with `--remote`/`--cidr`; avoid scanning out-of-scope ranges.
- Use `--report json` for parseable automation output.
- `--pod` mode uses the pod's service-account token — represents the in-cluster threat model.

Usage rules:
- Start with `--mapping`/passive to enumerate exposed components before any active testing.
- Pair findings with manual verification (kubelet ports 10250/10255, API 6443, etcd 2379, dashboard).
- Combine with cloud/cluster skills for exploitation context.

Failure recovery:
- If nothing is found remotely, components may be firewalled; try `--pod` (in-cluster) perspective.
- If access errors occur in `--pod` mode, check the service-account permissions.
- If scans are slow on a CIDR, narrow the range or use `--quick`.

For exploitation and hardening context, load skill `kubernetes`; for cloud posture, `prowler`.

If uncertain, query web_search with:
`site:github.com aquasecurity/kube-hunter <flag>`
