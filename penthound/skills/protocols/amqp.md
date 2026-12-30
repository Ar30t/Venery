---
name: amqp
description: AMQP / RabbitMQ message broker security testing for auth, vhost/permission gaps, management UI, and message injection
---

# AMQP / RabbitMQ

Security testing for AMQP message brokers, primarily RabbitMQ (also relevant to other AMQP 0-9-1 brokers). Brokers carry inter-service messages and often expose a management UI; weak authentication, permissive vhost permissions, exposed management/clustering ports, and unsafe message consumers lead to data exposure, message injection, and RCE in consumers.

## Attack Surface

**Service**
- AMQP port 5672 (plain), 5671 (TLS); management UI 15672; clustering/EPMD 4369, 25672
- Auth (username/password, TLS cert), virtual hosts (vhosts), permissions (configure/write/read)
- Exchanges, queues, bindings, routing keys; the management HTTP API

**Consumers**
- Worker services consuming messages (Celery, Bull, Sidekiq-style) — deserialization/processing risk

## High-Value Targets

- Default `guest:guest` credentials (historically usable beyond localhost in misconfig)
- Management UI / API exposed (15672) with weak creds
- Over-broad vhost permissions allowing read of all queues
- Consumers deserializing or executing message contents

## Reconnaissance

```
nmap -p 5671,5672,15672,4369,25672 --script amqp-info <target>
# Management API (if exposed)
curl -u guest:guest http://<target>:15672/api/overview
curl -u guest:guest http://<target>:15672/api/queues
GET http://<target>:15672/                 # management UI login
```
- Try default `guest:guest`; check management API endpoints for vhosts/queues/users
- Erlang cookie / EPMD (4369) exposure indicates cluster attack surface

## Key Vulnerabilities

### Authentication & Default Credentials

- Default `guest:guest` (restricted to localhost by default, but misconfig/proxying re-exposes it)
- Weak/shared credentials across services
- No TLS → cleartext credentials and messages

### Management UI / API Exposure

- Port 15672 reachable externally with weak creds → full broker control
- Management API: list/read/purge queues, publish messages, create users, change permissions
- Read messages directly from queues via the API (`/api/queues/.../get`)

### vhost & Permission Gaps

- Users granted `.*` configure/write/read on all resources
- Cross-vhost access; missing isolation between tenants/services
- Ability to declare/delete exchanges and queues, rebind routing → traffic interception/injection

### Message Injection & Consumer Exploitation

- Publish crafted messages to queues consumed by privileged workers
- Consumers deserializing message bodies (pickle/Marshal/Java) → RCE (load skill `insecure_deserialization`)
- Message content reaching SQL/command sinks in consumers (load skills `sql_injection`, `command_injection`)
- Task-queue job injection (Celery `task`/args) → arbitrary task execution

### Clustering / Erlang

- Exposed EPMD (4369) and Erlang distribution (25672) with a known/guessable Erlang cookie → node takeover / RCE on the broker host
- Default/weak `.erlang.cookie`

### Denial of Service

- Queue flooding, unbounded message size, connection exhaustion
- Purge/delete of critical queues disrupting services

## Testing Methodology

1. **Probe** - Scan AMQP/management/cluster ports; identify RabbitMQ + version
2. **Auth** - Try default/weak creds on AMQP and management UI/API
3. **Management API** - Enumerate vhosts, queues, users, permissions; read messages
4. **Permission audit** - Check for `.*` grants and cross-vhost access
5. **Message injection** - Publish to consumer queues; test job/task injection
6. **Consumer sinks** - Deserialization/SQL/command in workers
7. **Cluster** - EPMD/Erlang cookie exposure for node-level RCE (authorized)

## Validation

1. For exposure/auth, show management API access listing/reading queues
2. For permissions, demonstrate reading/publishing across queues/vhosts beyond intended scope
3. For consumer RCE, show controlled proof (OAST/benign) via an injected message in an authorized lab
4. Document broker, creds, endpoints, and exact requests

## False Positives

- `guest` restricted to loopback and unreachable remotely (default secure behavior)
- Least-privilege per-vhost permissions; tenant isolation enforced
- Management UI/API behind auth + network restrictions
- Consumers using safe (data-only) message formats with validation
- TLS + cert auth; EPMD/distribution firewalled with strong Erlang cookie

## Impact

- Full broker control: read/inject/delete inter-service messages
- RCE in consumer workers via deserialization/injection
- Broker host RCE via Erlang distribution + weak cookie
- Service disruption via queue manipulation/DoS

## Pro Tips

1. Try `guest:guest` on the management API (15672) first — misconfigs re-expose it remotely
2. The management API can read message bodies directly (`/api/queues/.../get`) — quick data-exposure proof
3. `.*` permissions are the core authorization finding — enumerate user permissions
4. Injected messages hit consumers that often deserialize untrusted bodies → RCE
5. Exposed EPMD + weak Erlang cookie is broker-host RCE — check 4369/25672
6. No TLS means cleartext creds/messages on 5672
7. Pair with `insecure_deserialization` and `command_injection` for consumer impact

## Summary

AMQP brokers route trusted inter-service traffic and expose a powerful management plane, so weak auth, broad permissions, and exposed management/clustering ports yield full message control and consumer-side RCE. Require TLS and strong per-vhost least-privilege auth, restrict the management UI and Erlang distribution, and validate message contents in every consumer.
