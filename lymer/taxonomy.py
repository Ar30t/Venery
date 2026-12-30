"""Bundled, version-pinned threat-taxonomy allowlists for Lymer (Phase 3).

The model may tag a threat with standard references (CWE / CAPEC / MITRE ATT&CK /
OWASP Top 10). We validate those ids against small, curated, OFFLINE maps and drop
anything unknown in engine._normalize — the same defensive coercion already applied
to loose enums and flow endpoints. This gives traceable, filterable, auditor-legible
tags without a network dependency or a multi-MB data file.

Curated for the common web/cloud/app threat surface (not exhaustive): CWE Top 25
(2023) plus frequent web CWEs, the OWASP Top 10 (2021), and high-frequency CAPEC
patterns and ATT&CK (Enterprise v14) techniques. Unknown-but-real ids are simply
dropped, never fabricated.
"""

from __future__ import annotations

import re


OWASP_2021: dict[str, str] = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery (SSRF)",
}

CWE: dict[str, str] = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)",
    "CWE-77": "Improper Neutralization of Special Elements used in a Command",
    "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-site Scripting (XSS)",
    "CWE-89": "SQL Injection",
    "CWE-94": "Improper Control of Generation of Code (Code Injection)",
    "CWE-119": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
    "CWE-125": "Out-of-bounds Read",
    "CWE-190": "Integer Overflow or Wraparound",
    "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "CWE-209": "Generation of Error Message Containing Sensitive Information",
    "CWE-269": "Improper Privilege Management",
    "CWE-276": "Incorrect Default Permissions",
    "CWE-287": "Improper Authentication",
    "CWE-295": "Improper Certificate Validation",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-307": "Improper Restriction of Excessive Authentication Attempts",
    "CWE-311": "Missing Encryption of Sensitive Data",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-362": "Concurrent Execution using Shared Resource (Race Condition)",
    "CWE-384": "Session Fixation",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-416": "Use After Free",
    "CWE-434": "Unrestricted Upload of File with Dangerous Type",
    "CWE-476": "NULL Pointer Dereference",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-521": "Weak Password Requirements",
    "CWE-522": "Insufficiently Protected Credentials",
    "CWE-601": "URL Redirection to Untrusted Site (Open Redirect)",
    "CWE-611": "Improper Restriction of XML External Entity Reference (XXE)",
    "CWE-639": "Authorization Bypass Through User-Controlled Key (IDOR)",
    "CWE-732": "Incorrect Permission Assignment for Critical Resource",
    "CWE-770": "Allocation of Resources Without Limits or Throttling",
    "CWE-787": "Out-of-bounds Write",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-862": "Missing Authorization",
    "CWE-863": "Incorrect Authorization",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-1021": "Improper Restriction of Rendered UI Layers or Frames (Clickjacking)",
}

CAPEC: dict[str, str] = {
    "CAPEC-1": "Accessing Functionality Not Properly Constrained by ACLs",
    "CAPEC-62": "Cross Site Request Forgery",
    "CAPEC-63": "Cross-Site Scripting (XSS)",
    "CAPEC-66": "SQL Injection",
    "CAPEC-94": "Adversary in the Middle (AiTM)",
    "CAPEC-98": "Phishing",
    "CAPEC-100": "Overflow Buffers",
    "CAPEC-112": "Brute Force",
    "CAPEC-115": "Authentication Bypass",
    "CAPEC-122": "Privilege Abuse",
    "CAPEC-125": "Flooding (Denial of Service)",
    "CAPEC-126": "Path Traversal",
    "CAPEC-151": "Identity Spoofing",
    "CAPEC-186": "Malicious Software Update",
    "CAPEC-233": "Privilege Escalation",
    "CAPEC-242": "Code Injection",
    "CAPEC-248": "Command Injection",
    "CAPEC-310": "Scanning for Vulnerable Software",
    "CAPEC-593": "Session Hijacking",
    "CAPEC-664": "Server Side Request Forgery",
}

# MITRE ATT&CK Enterprise (base techniques; sub-techniques fold to their base).
ATTACK: dict[str, str] = {
    "T1040": "Network Sniffing",
    "T1059": "Command and Scripting Interpreter",
    "T1068": "Exploitation for Privilege Escalation",
    "T1071": "Application Layer Protocol",
    "T1078": "Valid Accounts",
    "T1090": "Proxy",
    "T1098": "Account Manipulation",
    "T1110": "Brute Force",
    "T1133": "External Remote Services",
    "T1136": "Create Account",
    "T1190": "Exploit Public-Facing Application",
    "T1195": "Supply Chain Compromise",
    "T1199": "Trusted Relationship",
    "T1212": "Exploitation for Credential Access",
    "T1213": "Data from Information Repositories",
    "T1485": "Data Destruction",
    "T1498": "Network Denial of Service",
    "T1499": "Endpoint Denial of Service",
    "T1505": "Server Software Component",
    "T1525": "Implant Internal Image",
    "T1530": "Data from Cloud Storage",
    "T1538": "Cloud Service Dashboard",
    "T1552": "Unsecured Credentials",
    "T1556": "Modify Authentication Process",
    "T1557": "Adversary-in-the-Middle",
    "T1565": "Data Manipulation",
    "T1567": "Exfiltration Over Web Service",
    "T1580": "Cloud Infrastructure Discovery",
    "T1610": "Deploy Container",
    "T1611": "Escape to Host",
}

# Anchor to the recognized prefix (or a lone numeric token) and int()-normalize
# the digits — so zero-padded ids ("CWE-079") map correctly and stray leading
# numbers ("Top10 A03") don't get mis-captured.
_CWE_RE = re.compile(r"cwe[-\s_]*0*(\d+)", re.IGNORECASE)
_CAPEC_RE = re.compile(r"capec[-\s_]*0*(\d+)", re.IGNORECASE)
_ATTACK_RE = re.compile(r"t[-\s_]*(\d{4})", re.IGNORECASE)  # base technique; subs fold
_OWASP_RE = re.compile(r"a(\d{1,2})", re.IGNORECASE)  # require the 'A' prefix
_BARE_NUM = re.compile(r"0*(\d+)")


def _norm_cwe(raw: str) -> str | None:
    s = raw.strip()
    m = _CWE_RE.search(s) or _BARE_NUM.fullmatch(s)
    return f"CWE-{int(m.group(1))}" if m else None


def _norm_capec(raw: str) -> str | None:
    s = raw.strip()
    m = _CAPEC_RE.search(s) or _BARE_NUM.fullmatch(s)
    return f"CAPEC-{int(m.group(1))}" if m else None


def _norm_attack(raw: str) -> str | None:
    # Fold sub-techniques (T1190.001) onto their base technique (T1190).
    m = _ATTACK_RE.search(raw)
    return f"T{m.group(1)}" if m else None


def _norm_owasp(raw: str) -> str | None:
    m = _OWASP_RE.search(raw)
    return f"A{int(m.group(1)):02d}:2021" if m else None


def validate_refs(kind: str, ids: object) -> list[str]:
    """Normalize a list of raw taxonomy ids and keep only the ones in the bundled
    allowlist for ``kind`` (cwe|capec|attack|owasp). Tolerant of junk: non-list ->
    [], unknown/garbage ids dropped, duplicates removed, order preserved."""
    if not isinstance(ids, list):
        return []
    normalizer = {
        "cwe": _norm_cwe,
        "capec": _norm_capec,
        "attack": _norm_attack,
        "owasp": _norm_owasp,
    }.get(kind)
    table = {"cwe": CWE, "capec": CAPEC, "attack": ATTACK, "owasp": OWASP_2021}.get(kind)
    if normalizer is None or table is None:
        return []
    out: list[str] = []
    for raw in ids:
        norm = normalizer(str(raw))
        if norm and norm in table and norm not in out:
            out.append(norm)
    return out
