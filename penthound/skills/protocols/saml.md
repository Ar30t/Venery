---
name: saml
description: SAML 2.0 security testing covering assertion tampering, signature wrapping, XML injection, ACS manipulation, and IdP/SP confusion attacks
---

# SAML 2.0

Security testing for SAML-based Single Sign-On (enterprise SSO). Focus on XML signature validation flaws, assertion wrapping, recipient/audience manipulation, replay, and IdP-initiated flow abuse. Pair with `oauth_oidc` for OIDC-only flows and `auth0` when Auth0 acts as SAML bridge.

## Attack Surface

**Roles**
- Identity Provider (IdP): Okta, Azure AD, ADFS, PingFederate, Keycloak
- Service Provider (SP): application consuming SAML assertions

**Bindings**
- HTTP-POST (SAMLResponse in form body) — most common
- HTTP-Redirect (deflated, base64, signed query)
- Artifact binding (secondary request fetches assertion)

**Key Elements**
- `Assertion`, `Subject`, `Conditions`, `AudienceRestriction`
- `AuthnStatement`, `AttributeStatement` (roles, email, groups)
- `Signature` on assertion or response envelope
- `Recipient`, `Destination`, `InResponseTo`, `NotBefore`/`NotOnOrAfter`

## High-Value Targets

### Signature Wrapping (XSW)

Multiple signed elements — validator checks signature on decoy assertion while application processes attacker assertion:
- XSW variants (1–8): insert malicious assertion adjacent to signed copy
- Comment placement breaking canonicalization but passing verify

Test when SP source or known vulnerable libraries (old SimpleSAMLphp, Shibboleth configs).

### Assertion Tampering

Without valid signature or with broken validation:
- Alter `NameID` to victim email/UPN
- Modify `AttributeStatement` roles: `admin`, `groups`
- Change `SubjectConfirmationData@Recipient` to attacker ACS
- Extend `NotOnOrAfter` or remove `Conditions`

### XML Comment & Namespace Attacks

- Comments inside `NameID` or attribute values: `admin<!-- -->istrator`
- Duplicate attributes, namespace confusion
- XXE in SAML parsers (see `xxe`) — often disabled but verify

### ACS & Redirect Manipulation

- `AssertionConsumerServiceURL` not strictly validated
- Open redirect after SSO via `RelayState`
- Multiple ACS endpoints — register attacker ACS if metadata poisoning possible

### Replay & Token Lifetime

- Re-post captured `SAMLResponse` within validity window
- Missing `InResponseTo` check on SP-initiated flows
- IdP-initiated SSO without fresh auth context (`ForceAuthn` not requested)

### Metadata Trust

- Unsigned or tampered SP/IdP metadata
- Certificate rollover confusion — old IdP cert still trusted
- Entity ID mismatch between metadata and runtime

## Reconnaissance

**Discover SAML**
```
# SP-initiated login redirect
GET /login/saml
GET /auth/saml/init

# Metadata
GET /metadata.xml
GET /saml/metadata
GET /FederationMetadata/2007-06/FederationMetadata.xml
```

**Capture flow**
- Intercept base64 `SAMLResponse` POST to ACS endpoint
- Decode: `echo '<payload>' | base64 -d | xmllint --format -`
- Note signing cert, Audience, Recipient, NameID format (email vs persistent)

**Tools**
- SAML Raider (Burp extension) for signing/replay in authorized testing
- `samltool` / custom Python (`python3 -m signxml`) for crafted assertions in lab

## Methodology

1. Map IdP, SP entity IDs, ACS URLs, and NameID format from metadata and traffic.
2. Capture legitimate response; analyze signature placement and validated elements.
3. Test tampering: NameID swap, role attribute injection, audience/recipient changes.
4. Attempt signature wrapping if library/version suggests susceptibility.
5. Test replay of valid assertion and RelayState open redirect.
6. Compare SAML path vs parallel OIDC/local login for authorization parity (`oauth_oidc`).

## Validation

- Account takeover requires login as victim or elevated role via modified assertion accepted by SP.
- Signature bypass must show SP processed unsigned or wrongly signed assertion.
- RelayState redirect must demonstrate open redirect or token leakage, not just reflection.

## Reporting

- Include IdP/SP product if known, ACS URL, affected SAML element, and attack variant (XSW, tamper, replay).
- Attach decoded assertion structure (redact signatures/PII).
- Recommend: strict signature referential validation, single assertion processing, short assertion lifetime, signed metadata.

## Related Skills

- `oauth_oidc` — OIDC alternative flows on same app
- `auth0` — Auth0 SAML connections
- `xxe` — XML parser issues in SAML stacks
- `open_redirect` — RelayState abuse
- `authentication_jwt` — SAML→JWT mapping flaws at SP
