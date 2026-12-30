---
name: xpath_injection
description: XPath and XQuery injection testing for authentication bypass, blind node extraction, and filter manipulation
---

# XPath Injection

XPath injection occurs when user input is concatenated into XPath/XQuery expressions used to query XML documents or XML databases. Like SQL injection, attacker input can rewrite the query to bypass authentication or extract the entire document, but XPath has no access control, so a single injection often dumps everything.

## Attack Surface

**Scope**
- Login and lookup features backed by XML data stores or XML config
- SOAP/XML APIs that build XPath from request fields
- XML databases (eXist-db, BaseX, MarkLogic) and `XmlDocument.SelectNodes`-style queries
- Search/filter endpoints over XML content

**Sink Indicators**
- `selectNodes`, `selectSingleNode`, `evaluate(xpath)`, `xmlDoc.xpath(...)`
- Languages: Java (`XPathFactory`), .NET (`SelectNodes`), PHP (`DOMXPath::query`), Python (`lxml.etree.XPath`)

## Key Vulnerabilities

### Authentication Bypass

- Query like `//user[name/text()='USER' and password/text()='PASS']`
- Inject `' or '1'='1` into username/password to make the predicate always true
- Comment-free truncation: XPath 1.0 has no comments; instead close the string and add `or true()`
- Example: username `' or ''='` → `//user[name='' or ''='' and password='']`

### Blind / Boolean Extraction

- No data reflected; use boolean oracle (login success/failure, result present/absent)
- `string-length(//user[1]/password)` to find length: `' or string-length(...)=8 or 'a'='b`
- `substring(//user[1]/password,1,1)='a'` to extract char-by-char
- `count(//user)` to enumerate node counts; `name(//*[1])` to learn structure

### Structure Discovery

- `//*` selects everything; `//*[position()=N]` walks nodes
- `local-name()`, `name()`, `namespace-uri()` to map element/attribute names
- `//user[1]/*[1]/text()` to read first child values

### XQuery / Second-Order

- XQuery FLWOR expressions allow richer extraction and sometimes function calls (`doc()`, file access)
- Stored input later used in an XPath/XQuery (second-order) — test persisted fields

## Bypass Techniques

- Quote context: alternate `'` vs `"` depending on how the query string is built
- Use `concat()` to assemble strings when quotes are filtered
- Numeric/position predicates avoid quotes entirely
- `translate()` for case folding when comparisons are case-sensitive
- For filters blocking `or`/`and`, use `|` union or predicate stacking

## Testing Methodology

1. **Detect XML backing** - SOAP/XML APIs, XML error strings, `.xml` data hints
2. **Break the query** - Submit a lone `'` or `"`; look for XPath parse errors
3. **Boolean oracle** - Inject `' or '1'='1` vs `' or '1'='2`; compare outcomes
4. **Auth bypass** - Always-true predicates on login fields
5. **Blind extraction** - `string-length` then `substring` to read values char-by-char
6. **Structure mapping** - `name()`, `count()`, position predicates to learn the tree
7. **Second-order** - Persist payloads, then trigger the consuming query

## Validation

1. Show a crafted predicate changes results in a logic-controlled way (true vs false payloads differ)
2. For bypass, authenticate without valid credentials
3. For extraction, recover a partial value reproducibly through the boolean/length oracle
4. Document the payload and the reconstructed XPath expression

## False Positives

- Parameterized XPath (variable binding via `XPathVariableResolver`/`setVariable`) — input not interpolated
- Fully escaped/encoded input that lands as a literal string
- Generic errors from malformed XML input rather than query manipulation
- Apparent "always true" behavior from an endpoint that ignores the field entirely

## Impact

- Authentication bypass and unauthorized access
- Full disclosure of the backing XML document (XPath enforces no row/record-level access control)
- In XQuery contexts, potential file access or further injection

## Pro Tips

1. XPath has no native comments — use `or`/`and` logic and string-closing rather than `--`
2. Numeric and `position()` predicates extract data without needing quotes
3. `substring()`+`string-length()` is the reliable blind extraction pattern
4. Because XPath lacks access control, one injection usually exposes the whole document
5. `concat()` defeats quote filters; `translate()` handles case sensitivity
6. Test persisted fields for second-order XPath injection
7. In white-box, look for string-concatenated `evaluate`/`SelectNodes` calls and recommend variable binding

## Summary

XPath queries built by concatenating input are as dangerous as raw SQL, and with no record-level access control a single boolean oracle can dump the entire XML store. Bind variables instead of concatenating, and validate input against an allowlist where binding is unavailable.
