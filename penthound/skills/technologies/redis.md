---
name: redis
description: Redis security testing for unauthenticated access, RCE via module/replication/cron, SSRF-to-Redis, and Lua sandbox
---

# Redis

Security testing for Redis (and forks like Valkey/KeyDB). Redis is frequently exposed without authentication and offers powerful primitives that turn read/write access into remote code execution. Focus on exposure, auth/ACL, RCE techniques, and reaching Redis indirectly via SSRF.

## Attack Surface

**Service**
- Default port 6379 (6380 TLS); cluster bus ports (16379)
- Auth: `requirepass`, ACLs (Redis 6+), `protected-mode`, network binding
- Sentinel (26379) and replication

**Indirect Access**
- SSRF to Redis via gopher/dict protocols (load skill `ssrf`)
- App layer using Redis for sessions, cache, queues (data tampering)

## High-Value Targets

- Internet- or internal-exposed Redis with no auth / default password
- Write access enabling RCE (module load, replication, cron/webshell write)
- Session/cache stores (forge sessions, poison cache)
- Lua scripting surface

## Reconnaissance

```
nmap -p 6379,6380,26379 --script redis-info <target>
redis-cli -h <target> ping        # PONG if reachable
redis-cli -h <target> info        # server/version/config if unauth
redis-cli -h <target> CONFIG GET '*'
```
- `-NOAUTH Authentication required` indicates auth is set; otherwise likely open
- Source-aware: grep connection strings, `EVAL`, `CONFIG SET`, unsanitized keys built from input

## Key Vulnerabilities

### Unauthenticated / Weak Auth Exposure

- No `requirepass`/ACL and reachable → full read/write
- `protected-mode` disabled while bound to non-loopback
- Default or weak password; password in client-readable config/bundles

### RCE Techniques (with write access)

- **CONFIG + cron**: `CONFIG SET dir /var/spool/cron`, `CONFIG SET dbfilename root`, write a key containing a cron line, `SAVE` → command execution
- **Webshell write**: `CONFIG SET dir /var/www/html`, `dbfilename shell.php`, set a PHP payload key, `SAVE`
- **SSH key write**: write `authorized_keys` to a user's `.ssh`
- **Replication RCE / module load**: `SLAVEOF`/`REPLICAOF` to attacker, then `MODULE LOAD` a malicious `.so` (RedisModules-ExecuteCommand / redis-rogue-server)
- **MODULE LOAD** directly if a writable module path exists

### Lua Scripting

- `EVAL` Lua sandbox — historically escapable for command execution / info leak
- Resource abuse / DoS via expensive scripts

### SSRF-to-Redis

- Reach Redis from a vulnerable server via `gopher://`/`dict://` (load skill `ssrf`)
- Craft RESP/inline commands through gopher to run CONFIG/SET sequences
- Common pivot from web SSRF to internal Redis RCE

### App-Layer Abuse

- Session store: read/forge session keys → account takeover
- Cache poisoning by writing crafted keys
- Key injection: keys built from unsanitized input enabling overwrite/collision
- Queue tampering (RQ/Celery/Sidekiq) → job injection / deserialization (load skill `insecure_deserialization`)

## Testing Methodology

1. **Probe** - Scan ports; `ping`/`info` without auth
2. **Auth/ACL** - Check `requirepass`, ACL users, `protected-mode`, default creds
3. **Recon config** - `CONFIG GET dir/dbfilename`, version, persistence settings
4. **RCE feasibility** - With write access, assess cron/webshell/SSH/module/replication paths (authorized, controlled)
5. **Lua** - Test `EVAL` reachability and sandbox behavior
6. **SSRF pivot** - From web SSRF, attempt gopher-to-Redis
7. **App abuse** - Session/cache/queue tampering and key injection

## Validation

1. For exposure, show unauthenticated `INFO`/key access (read-only proof)
2. For RCE, demonstrate a controlled, benign proof (OAST callback / harmless file write) in an authorized lab
3. For SSRF pivot, show a Redis command executed via gopher
4. Document host, auth state, and exact commands

## False Positives

- Auth/ACL enabled with least privilege and loopback/firewalled binding
- `protected-mode` on and bound to localhost
- Read-only ACL preventing CONFIG/SAVE/MODULE (no RCE path)
- Managed Redis with command restrictions (CONFIG/MODULE disabled)
- TLS+auth required, no anonymous access

## Impact

- Remote code execution and host compromise (cron/webshell/module/replication)
- Full data exposure/tampering; session forgery → account takeover
- Internal compromise via SSRF-to-Redis pivot

## Pro Tips

1. Open, unauthenticated Redis is a frequent finding — always probe `ping`/`info` first
2. With write + CONFIG access, cron/webshell/SSH writes are reliable RCE paths
3. Replication + `MODULE LOAD` (rogue-server) is the modern RCE technique
4. Web SSRF + gopher reaches internal Redis — a classic chain to RCE
5. Check what CONFIG/MODULE/SAVE commands the ACL actually permits before claiming RCE
6. Session/cache/queue stores enable ATO and deserialization attacks at the app layer
7. Demonstrate RCE only with benign payloads in authorized environments

## Summary

Redis combines frequent unauthenticated exposure with primitives (CONFIG, SAVE, MODULE, replication, Lua) that escalate any write access to RCE. Require authentication and ACLs, enable protected-mode with restricted network binding, disable dangerous commands, and treat SSRF as a direct path into internal Redis.
