---
name: insecure_deserialization
description: Insecure deserialization testing across Java, PHP, Python, .NET, Ruby, and Node.js for gadget-chain RCE and object injection
---

# Insecure Deserialization

Untrusted serialized data passed into a native deserializer lets an attacker control object graphs. Depending on available "gadget" classes on the classpath, this escalates from object injection to property tampering, SSRF, file write, and remote code execution. Focus on identifying the format, confirming attacker control, and proving impact with the smallest safe payload.

## Attack Surface

**Scope**
- Cookies and hidden form fields storing serialized state (viewstate, session blobs)
- Caches, queues, and message buses (RabbitMQ, Kafka, Redis) carrying serialized objects
- RPC/RMI endpoints, JMX, and management interfaces
- File uploads parsed into objects (config import, "restore from backup")
- API parameters that round-trip server objects to clients

**Format Fingerprints**
- Java: magic bytes `AC ED 00 05`, or base64 `rO0AB...`
- PHP: `O:8:"stdClass":...`, `a:2:{...}` (serialize())
- Python pickle: opcodes; base64 often starts `gAS` (protocol 4/5) or `gAJ`
- .NET: `BinaryFormatter`/`LosFormatter`/`ObjectStateFormatter` (ViewState `__VIEWSTATE`), `AAEAAAD/////` base64
- Ruby: Marshal `\x04\x08`; YAML `--- !ruby/object:`
- Node.js: `node-serialize` `_$$ND_FUNC$$_`, JSON with `__proto__` (see prototype_pollution)

## High-Value Targets

- ASP.NET `__VIEWSTATE` without MAC / with known machineKey
- Java apps exposing JBoss/WebLogic/WebSphere/JMX, Apache Commons Collections on classpath
- PHP apps calling `unserialize()` on cookies or `phar://` wrappers reachable by file ops
- Python services using `pickle.loads`, `yaml.load` (non-safe), `jsonpickle`
- Ruby on Rails `Marshal.load`, unsafe `YAML.load`, cookie secret leakage

## Key Vulnerabilities

### Java

- Gadget chains via Commons Collections, Spring, Groovy, Hibernate, Rome
- Generate payloads with ysoserial; pick chain matching the dependency on classpath
- Look for `readObject`, `ObjectInputStream`, `XMLDecoder`, `XStream`, SnakeYAML `Constructor`
- JNDI injection (`InitialContext.lookup`) chains to LDAP/RMI for remote class loading (mind JDK trustURLCodebase mitigations; use local-classpath gadgets like BeanFactory)

### PHP

- `unserialize()` triggers magic methods: `__wakeup`, `__destruct`, `__toString`, `__call`
- POP chains assemble existing classes (framework/CMS) into a sink (file write, eval, SQL)
- `phar://` deserialization: file operations (`file_exists`, `fopen`, `getimagesize`) on attacker-controlled `phar://` path auto-deserialize embedded metadata

### Python

- `pickle.loads` executes `__reduce__` returning `(os.system, ("cmd",))`
- `yaml.load(data)` without `SafeLoader` enables `!!python/object/apply:os.system`
- `jsonpickle`, `dill`, `shelve` carry the same risk

### .NET

- `BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`, `JavaScriptSerializer` with `SimpleTypeResolver`, `Json.NET` with `TypeNameHandling != None`
- ViewState attack: forge `__VIEWSTATE` when MAC disabled or machineKey leaked (ysoserial.net `TypeConfuseDelegate`/`ActivitySurrogateSelector`)

### Ruby

- `Marshal.load` on untrusted data, universal RCE gadget chains
- `YAML.load` (pre-3.1 default) with `!ruby/object` instantiation
- Rails `secret_key_base` leak → forge signed/encrypted cookies → Marshal RCE

### Node.js

- `node-serialize`, `funcster`, `serialize-to-js` evaluate embedded functions via `_$$ND_FUNC$$_`
- `__proto__` pollution through JSON merges (load skill `prototype_pollution`)

## Detection

1. Fingerprint the format (magic bytes / base64 prefixes above)
2. Confirm attacker control: flip a byte and observe a parse error vs. silent acceptance
3. Establish an OAST oracle before weaponizing: craft a gadget that triggers DNS/HTTP callback
4. Only after confirming control, attempt minimal proof of impact

## Bypass Techniques

- Encoding layers: base64, gzip+base64, URL-encoding; peel each before fingerprinting
- WAF evasion: alternate serialization protocols/versions, whitespace, property reordering
- Class allowlists: find a permitted gadget reachable from the sink
- For Java, swap gadget chains until one matches the actual dependency versions

## Testing Methodology

1. **Locate sinks** - Cookies, view state, caches, queues, uploads, RPC; in white-box grep for deserializers
2. **Fingerprint** - Identify format and serializer library/version
3. **Prove control** - Mutation tests to confirm server parses your bytes
4. **OAST oracle** - DNS/HTTP callback gadget to confirm execution without payload risk
5. **Select chain** - Match gadget to classpath/framework
6. **Minimal impact** - Harmless command (`id`, OAST ping) or benign file read
7. **Document** - Exact bytes, encoding layers, and the controlling parameter

## Validation

1. Show the parameter/cookie is deserialized server-side (mutation → distinct behavior)
2. Demonstrate execution via OAST interaction tied to the server, not the client
3. Where authorized, show a single benign command result; do not run destructive payloads
4. Confirm reproducibility and capture the full encoded payload

## False Positives

- JSON/Protobuf/MessagePack parsed into DTOs without polymorphic type handling (data-only)
- Signed+MAC-verified blobs where tampering yields integrity errors
- "Serialized-looking" strings that are opaque tokens validated server-side
- OAST callbacks originating from the tester's IP (client-side fetch, not the server)

## Impact

- Remote code execution and full host compromise
- SSRF, arbitrary file read/write, and auth bypass via forged trusted objects
- Lateral movement through message buses and shared caches

## Pro Tips

1. Always set up an OAST oracle before launching an RCE payload; confirm execution safely first
2. ViewState without MAC or with a leaked machineKey is a reliable .NET RCE path
3. PHP `phar://` turns any file-stat sink into a deserialization trigger; hunt file operations
4. Python `yaml.load` vs `yaml.safe_load` is the single most common Python finding
5. For Java, enumerate dependency versions (white-box or error leaks) to pick the right ysoserial chain
6. Leaked framework secrets (Rails `secret_key_base`, ASP.NET machineKey) convert signed cookies into RCE
7. Keep payloads minimal and idempotent; deserialization gadgets can be destructive

## Summary

Native deserializers reconstruct attacker-defined object graphs and invoke lifecycle methods that existing code never expected to run on hostile input. Treat any serialized blob crossing a trust boundary as a potential RCE channel, and prefer data-only formats with explicit schemas.
