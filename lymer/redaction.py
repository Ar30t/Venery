"""Secret redaction for Lymer source documents.

Threat modeling ships user-supplied source code, PRDs, and config text to a
third-party LLM. For a *security* product, leaking credentials that way is
unacceptable, so every source document is scrubbed before it reaches the model.

:func:`redact_secrets` masks high-signal secret formats — cloud keys, API
tokens, private keys, credentials embedded in connection strings, and
``KEY = secret`` style assignments for sensitive key names — while preserving
the surrounding structure. ``DATABASE_URL=postgres://app:****@db/prod`` still
tells the model "this uses Postgres", just without the password. It is
deliberately conservative (pattern-based, not entropy-based) so it does not
mangle ordinary prose: a sensitive *key name* must be followed by a ``:``/``=``
separator and a value to be redacted, so phrases like "rotate the API key"
are left untouched.
"""

from __future__ import annotations

import re


_PLACEHOLDER = "[REDACTED]"

# Ordered (compiled pattern, replacement) rules. Structured/contextual rules run
# before the standalone-token rules so a secret inside an assignment or URL is
# masked once (and not double-counted by a later token rule).
_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    # PEM private key blocks (any flavor) — masked first so nothing inside matches.
    (
        re.compile(
            r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED-PRIVATE-KEY]",
    ),
    # Credentials in URI connection strings: scheme://user:PASSWORD@host
    (
        re.compile(
            r"(?P<pre>\b[a-z][a-z0-9+.\-]*://[^\s:/@]+:)(?P<secret>[^@\s/]+)(?P<at>@)",
            re.IGNORECASE,
        ),
        r"\g<pre>" + _PLACEHOLDER + r"\g<at>",
    ),
    # Bearer tokens in headers / config.
    (
        re.compile(r"(?i)\b(?P<kw>bearer\s+)[A-Za-z0-9._\-]{12,}"),
        r"\g<kw>" + _PLACEHOLDER,
    ),
    # KEY = secret / "key": "secret" where the key name looks sensitive.
    (
        re.compile(
            r"""(?ix)
            (?P<key>
                [\w.\-]*
                (?:secret|passwd|password|pwd|token|api[_-]?key|access[_-]?key
                   |secret[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token)
                [\w.\-]*
            )
            (?P<sep>["']?\s*[:=]\s*)
            (?P<q>["']?)
            (?P<val>[^\s"']+)
            (?P=q)
            """
        ),
        r"\g<key>\g<sep>\g<q>" + _PLACEHOLDER + r"\g<q>",
    ),
    # Standalone token formats (distinctive enough to be near-zero false positive).
    (re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"), "[REDACTED-JWT]"),
    (
        re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA|AGPA|ANPA|ANVA)[0-9A-Z]{16}\b"),
        "[REDACTED-AWS-KEY]",
    ),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED-GH-TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED-SLACK-TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "[REDACTED-GOOGLE-KEY]"),
    (re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"), "[REDACTED-STRIPE-KEY]"),
)


def redact_secrets(text: str) -> tuple[str, int]:
    """Mask secrets in ``text``; return ``(redacted_text, n_redacted)``.

    ``n_redacted`` is the number of distinct secret matches replaced — useful
    for logging how much was scrubbed without revealing what.
    """
    if not text:
        return text, 0

    total = 0
    for pattern, replacement in _RULES:
        text, n = pattern.subn(replacement, text)
        total += n
    return text, total
