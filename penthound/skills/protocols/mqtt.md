---
name: mqtt
description: MQTT broker security testing for anonymous access, topic authorization, wildcard subscription, and message injection
---

# MQTT

Security testing for MQTT brokers and IoT/messaging deployments (Mosquitto, EMQX, HiveMQ, VerneMQ, AWS IoT, etc.). MQTT brokers frequently allow anonymous connections and lack per-topic authorization, letting an attacker subscribe to all traffic, inject control messages, and pivot into connected devices and backends.

## Attack Surface

**Service**
- Ports: 1883 (plain), 8883 (TLS), 8083/8084 (MQTT over WebSocket), 9001
- Authentication (username/password, client cert, token) and ACLs (per-topic)
- Topics and wildcards (`#` multi-level, `+` single-level), retained messages, QoS, LWT
- Bridges to other brokers / cloud IoT

## High-Value Targets

- Anonymous-accessible brokers
- `#` subscription exposing all topics (full traffic capture)
- Control/command topics (device actuation, firmware, config)
- Retained messages holding credentials/state
- `$SYS/#` topics leaking broker internals

## Reconnaissance

```
nmap -p 1883,8883,8083,8084,9001 --script mqtt-subscribe <target>
# Subscribe to everything (mosquitto clients)
mosquitto_sub -h <target> -t '#' -v
mosquitto_sub -h <target> -t '$SYS/#' -v        # broker stats/info
# Test publish
mosquitto_pub -h <target> -t 'test/topic' -m 'probe'
```
- Connect anonymously vs with creds; observe CONNACK return code
- WebSocket MQTT reachable from browsers (check 8083/8084 paths)

## Key Vulnerabilities

### Anonymous / Weak Authentication

- `allow_anonymous true` (Mosquitto default in older versions) → open broker
- Default/weak credentials; shared credentials across all devices
- No TLS → credentials and messages in cleartext (sniffable)

### Missing Topic Authorization (ACL)

- Any authenticated (or anonymous) client can subscribe to `#` → read all device/user data
- Clients can publish to any topic → inject commands to other devices
- `$SYS/#` readable → broker version, client list, topic stats, internal info

### Message Injection / Device Control

- Publish to actuator/command topics to control devices (locks, valves, lights, vehicles)
- Spoof sensor data to backends consuming the topics
- Replay captured messages; no message authentication/integrity

### Retained Messages & LWT

- Retained messages persist secrets/state for new subscribers
- Last Will and Testament abuse to inject messages on disconnect

### Payload-Level Injection

- Backends parsing MQTT payloads → SQLi/NoSQLi/command injection downstream (load skills `sql_injection`, `command_injection`)
- JSON/binary payload deserialization (load skill `insecure_deserialization`)
- Topic names built from input causing collisions/traversal

### Denial of Service

- Connection flooding, large/retained message spam, QoS amplification
- Slow clients exhausting broker resources

## Testing Methodology

1. **Probe** - Scan MQTT ports; attempt anonymous CONNECT
2. **Auth check** - Default/weak creds; TLS presence
3. **Wildcard subscribe** - `#` and `$SYS/#` to assess read authorization and info leak
4. **Publish test** - Publish to arbitrary and command topics; check write authorization
5. **Retained/LWT** - Inspect retained messages; test LWT injection
6. **Downstream injection** - Payloads that reach backend parsers/devices
7. **Resilience** - Bounded DoS/flood tests (avoid real outages)

## Validation

1. For anonymous/ACL issues, show subscription to `#` capturing other clients' messages
2. For injection, demonstrate publishing a command that affects a device/backend (authorized lab)
3. For info leak, show `$SYS` data or retained secrets
4. Document broker, auth state, topics, and exact client commands

## False Positives

- Anonymous disabled with per-topic ACLs enforced (subscribe/publish denied)
- TLS + client-cert auth required
- `$SYS` access restricted; wildcard subscriptions denied by ACL
- Backends validating/authenticating message content
- Brokers with connection/rate limits mitigating DoS

## Impact

- Full disclosure of device/user telemetry and credentials via `#`
- Physical/operational impact by injecting device commands (IoT, ICS, vehicles)
- Backend compromise via payload injection
- Broker DoS affecting all connected devices

## Pro Tips

1. `mosquitto_sub -t '#'` is the fastest authorization test — if it dumps traffic, it's a finding
2. `$SYS/#` leaks broker version and connected-client info for targeting
3. Retained messages are a quiet credential/state leak for any new subscriber
4. Publishing to command topics can cause real-world device actions — test carefully and authorized
5. No TLS means cleartext creds and messages — always check the transport
6. Treat MQTT payloads as untrusted input into backends (injection/deserialization)
7. Pair with `command_injection`/`insecure_deserialization` for downstream chaining

## Summary

MQTT brokers often default to open, unauthenticated, ACL-less operation, turning the message bus into a full read/write channel over connected devices and backends. Require TLS and authentication, enforce per-topic ACLs (deny `#`/`$SYS`), and validate message payloads at every consumer.
