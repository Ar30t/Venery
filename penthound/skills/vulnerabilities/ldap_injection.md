---
name: ldap_injection
description: LDAP injection testing for authentication bypass, filter manipulation, blind extraction, and DN injection
---

# LDAP Injection

LDAP injection abuses user input concatenated into LDAP search filters or distinguished names (DNs). Because LDAP filters use a prefix notation with wildcards and boolean operators, unsanitized input lets an attacker rewrite the query logic to bypass authentication, enumerate the directory, or escalate access.

## Attack Surface

**Scope**
- Login forms backed by LDAP/Active Directory bind or search
- User/group lookup, address book, and people-search features
- Self-service portals (password reset, profile lookup) querying the directory
- Any field interpolated into a filter `(attribute=value)` or a DN

**Filter Syntax Primer**
- Equality `(uid=alice)`, presence `(uid=*)`, substring `(cn=al*)`
- Boolean: AND `(&(a)(b))`, OR `(|(a)(b))`, NOT `(!(a))`
- Special chars requiring escaping: `* ( ) \ NUL` (RFC 4515), plus DN chars `, + " \ < > ;`

## Key Vulnerabilities

### Authentication Bypass

- Wildcard injection: username `*` or `*)(uid=*))(|(uid=*` to match all entries
- Always-true filter: `*)(|(objectclass=*))` collapses the AND into a match-all
- Bypassing password check by closing the username clause early and appending a presence filter
- Example into `(&(uid=USER)(password=PASS))`: `uid = *)(uid=*))%00` truncates remaining filter (NUL)

### Filter Manipulation / Blind Extraction

- Inject boolean conditions and observe result-count differences (login success/failure, result present/absent)
- Char-by-char extraction with substring filters: `(&(uid=admin)(password=a*))`, then `aa*`, etc.
- Enumerate attributes by toggling presence filters: `(&(uid=admin)(secretAttr=*))`
- AND/OR injection to widen scope: turn a narrow lookup into a directory dump

### DN Injection

- Input concatenated into a bind DN or add/modify DN
- Inject DN special chars to relocate the entry or change RDN
- Can affect authorization when group membership DNs are built from input

### Attribute / Operation Abuse

- Where the app builds add/modify operations, inject extra attributes (e.g., group membership)
- Blind boolean oracles via response timing or error differences

## Bypass Techniques

- Escaping gaps: test raw `*`, `(`, `)`, `\`, and `\00` (NUL) where escaping is incomplete
- Encoding: hex-escaped forms `\2a` (*), `\28` ( ( ), `\29` ( ) ) sometimes bypass naive filters
- Operator smuggling: inject `)(` to break out of the current clause and add your own
- Comment/truncation: NUL byte to discard the trailing portion of the filter

## Testing Methodology

1. **Identify LDAP usage** - Login, search, group lookup; AD/OpenLDAP error strings, `objectClass` hints
2. **Probe specials** - Submit `*`, `(`, `)`, `\`, `\00`; watch for filter errors vs altered results
3. **Boolean oracle** - Inject always-true/always-false clauses; compare result counts/auth outcomes
4. **Auth bypass** - Wildcard and clause-closing payloads on login fields
5. **Blind extraction** - Substring filters to read attribute values char-by-char
6. **DN context** - Where input lands in a DN, test DN special chars
7. **Confirm scope** - Determine whether read-only search or write operations are reachable

## Validation

1. Show a crafted input changes the result set or auth outcome in a logic-controlled way
2. For bypass, demonstrate authentication without valid credentials
3. For extraction, recover at least a partial attribute value reproducibly via the oracle
4. Document the exact payload and the inferred underlying filter/DN

## False Positives

- Inputs fully escaped per RFC 4515 (special chars neutralized) producing literal searches
- Parameterized LDAP APIs that bind values rather than concatenating filters
- Generic "user not found" responses that don't actually reflect filter manipulation
- Error messages caused by input length/format limits rather than filter breakage

## Impact

- Authentication bypass and account takeover
- Disclosure of directory contents (users, groups, sensitive attributes, password hashes)
- Privilege escalation via group membership manipulation (when writes are reachable)

## Pro Tips

1. `*)(uid=*))(|(uid=*` style payloads are classic AND-filter breakouts; tailor to the real attribute
2. NUL byte (`%00`/`\00`) truncation often discards the password clause entirely
3. Use result-count and login-outcome diffs as a blind boolean oracle
4. Substring filters (`val*`) enable reliable char-by-char extraction
5. Test both the filter context and any DN-building context separately
6. AD vs OpenLDAP error wording helps fingerprint and tune payloads
7. In white-box, grep for string-built filters: `"(uid=" + user + ")"`

## Summary

LDAP filters are code, and concatenating user input into them lets attackers rewrite query logic. Escape every special character per RFC 4515 or use parameterized directory APIs, and never build bind DNs from raw input.
