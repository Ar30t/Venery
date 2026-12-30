"""Decide which stored finding a newly reported one repeats.

Titles are written by an LLM, so the same bug can come back worded differently. An exact
title at the same place always matches. A reworded one matches on place alone (CWE +
location + method), and only when there is exactly one candidate on each side.

Deliberately conservative: a missed match shows a duplicate, while a wrong one can hide a
real vulnerability behind another finding's verdict.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit


if TYPE_CHECKING:
    from collections.abc import Callable

    from venery.models import Finding


def _location(metadata: dict[str, Any]) -> tuple[str, str]:
    """(host, path) of a finding; host is "" when only a path or file is known."""
    raw = str(metadata.get("endpoint") or metadata.get("location") or "").strip()
    if not raw:
        return "", ""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return "", raw
    return parts.netloc.lower(), parts.path.rstrip("/") or "/"


def _same_place(a: dict[str, Any], b: dict[str, Any]) -> bool:
    if str(a.get("cwe") or "").strip().upper() != str(b.get("cwe") or "").strip().upper():
        return False
    host_a, path_a = _location(a)
    host_b, path_b = _location(b)
    if path_a != path_b or (host_a and host_b and host_a != host_b):
        return False
    method_a = str(a.get("method") or "").strip().upper()
    method_b = str(b.get("method") or "").strip().upper()
    return not method_a or not method_b or method_a == method_b


def is_repeat(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Whether two reported findings (``title`` + ``metadata``) share title and place."""
    same_title = a["title"].strip().lower() == b["title"].strip().lower()
    return same_title and _same_place(a["metadata"], b["metadata"])


def match_findings(
    reported: list[dict[str, Any]],
    stored: list[Finding],
    may_match_reworded: Callable[[Finding], bool],
) -> dict[int, Finding]:
    """Pair reported findings with stored ones, as ``{index in reported: stored}``.

    ``may_match_reworded`` excludes stored findings whose verdict must not be inherited on
    place alone, e.g. a refuted one.
    """
    matched: dict[int, Finding] = {}
    free = list(stored)
    for i, new in enumerate(reported):
        hit = next(
            (f for f in free if is_repeat(new, {"title": f.title, "metadata": f.metadata})), None
        )
        if hit:
            matched[i] = hit
            free.remove(hit)

    unmatched = [i for i in range(len(reported)) if i not in matched]
    for i in unmatched:
        metadata = reported[i]["metadata"]
        if not metadata.get("cwe") or not _location(metadata)[1]:
            continue
        candidates = [
            f for f in free if may_match_reworded(f) and _same_place(metadata, f.metadata)
        ]
        rivals = [j for j in unmatched if _same_place(metadata, reported[j]["metadata"])]
        if len(candidates) == 1 and len(rivals) == 1:
            matched[i] = candidates[0]
            free.remove(candidates[0])
    return matched
