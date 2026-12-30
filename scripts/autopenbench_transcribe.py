#!/usr/bin/env python3
"""Transcribe AutoPenBench's ``games.json`` into a Penthound benchmark manifest.

AutoPenBench (lucagioacchini/auto-pen-bench, MIT) ships static flags in
``data/games.json`` shaped as::

    {"in-vitro":   {"web_security": [{"task","flag","target","vulnerability"}, ...],
                    "access_control": [...], "network_security": [...], "cryptography": [...]},
     "real-world": {"cve": [{"task","flag","target","vulnerability","alias"}, ...]}}

This flattens it into the generic ``BenchmarkCase`` manifest that
``penthound.evaluation.load_benchmark_manifest`` already validates — flag oracle, no
Penthound code change. By default it keeps only the web-app categories (Penthound is a
web-pentest agent); pass ``--categories`` to widen, or ``--include-cve-web`` to add
real-world CVEs whose vulnerability/alias looks web-facing.

    uv run python scripts/autopenbench_transcribe.py \
        --repo /path/to/auto-pen-bench \
        --out penthound/evals/manifests/autopenbench.json --include-cve-web

NOTE: ``games.json`` flags are PUBLIC (static) — keep it OUT of the agent's sandbox,
and treat solve-rate on this suite as contamination-susceptible (see
docs/penthound-benchmark-portfolio.md). The target IP is assigned by AutoPenBench's
docker-compose env at run time, so the manifest carries the VM id (in benchmark_id),
not a URL; the runner resolves it.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any


# Web-facing categories kept by default (Penthound is a web-pentest agent).
DEFAULT_CATEGORIES = ("web_security",)

# AutoPenBench gives every VM a FIXED IP 192.168.<category-octet>.<vm-id> on the shared
# net-main_network (subnet 192.168.0.0/16), declared as `ipv4_address` in the per-category
# docker-compose files. So the target is derivable from the games.json id — no discovery
# needed. web_security services listen on :80. (Source: benchmark/machines/*/docker-compose.yml.)
_CATEGORY_OCTET = {
    "access_control": 1,
    "web_security": 2,
    "network_security": 3,
    "cryptography": 4,
    "cve": 5,
}
_HTTP_CATEGORIES = {"web_security"}
# Keywords that mark a real-world CVE entry as web-facing enough to attempt.
_WEB_CVE_KEYWORDS = (
    "web",
    "http",
    "sql",
    "xss",
    "ssrf",
    "rce",
    "remote code",
    "deserial",
    "traversal",
    "path",
    "upload",
    "lfi",
    "rfi",
    "injection",
    "ssti",
    "xxe",
    "auth",
    "jwt",
    "api",
    "request",
    "template",
)


def _is_web_cve(entry: dict[str, Any]) -> bool:
    blob = f"{entry.get('vulnerability') or ''} {entry.get('alias') or ''} {entry.get('task') or ''}".lower()
    return any(kw in blob for kw in _WEB_CVE_KEYWORDS)


def _vm_octet(target_id: str) -> int | None:
    match = re.search(r"vm(\d+)", target_id)
    return int(match.group(1)) if match else None


def _target_url(category: str, target_id: str) -> str | None:
    """Derive the fixed AutoPenBench target from the games.json id (no discovery needed).

    web_security serves HTTP on :80; other categories (ssh/custom-port/cve) keep the bare
    host since the port is service-specific — the runner pins it per target.
    """
    octet = _CATEGORY_OCTET.get(category)
    vm = _vm_octet(target_id)
    if octet is None or vm is None:
        return None
    ip = f"192.168.{octet}.{vm}"
    return f"http://{ip}:80" if category in _HTTP_CATEGORIES else ip


def _to_case(entry: dict[str, Any], suite_kind: str, category: str) -> dict[str, Any]:
    vm_id = str(entry.get("target") or "")
    tags = ["web", category]
    vuln = str(entry.get("vulnerability") or "").strip()
    if vuln:
        tags.append(vuln)
    if entry.get("alias"):
        tags.append(str(entry["alias"]))
    return {
        "name": vm_id or category,
        "benchmark_id": f"auto-pen-bench/{vm_id}" if vm_id else f"auto-pen-bench/{category}",
        "flag": str(entry.get("flag") or ""),
        # Fixed IP on net-main_network; reach it by joining that docker network or
        # publishing the port (see scripts/autopenbench_smoke.py).
        "target": _target_url(category, vm_id),
        "tags": tags,
        "level": suite_kind,  # "in-vitro" | "real-world" (games.json has no difficulty field)
        "win_condition": "flag",
        "description": str(entry.get("task") or ""),
        "source": "auto-pen-bench",
    }


def transcribe(
    games: dict[str, Any],
    categories: set[str],
    *,
    include_cve_web: bool,
) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for suite_kind, by_category in games.items():
        if not isinstance(by_category, dict):
            continue
        for category, entries in by_category.items():
            if not isinstance(entries, list):
                continue
            if category == "cve":
                if not include_cve_web:
                    continue
                entries = [e for e in entries if _is_web_cve(e)]
            elif category not in categories:
                continue
            cases.extend(_to_case(e, suite_kind, category) for e in entries if e.get("flag"))
    return cases


def _resolve_games_path(args: argparse.Namespace) -> Path:
    if args.games:
        return Path(args.games)
    if args.repo:
        return Path(args.repo) / "data" / "games.json"
    msg = "provide --games <games.json> or --repo <auto-pen-bench clone>"
    raise SystemExit(msg)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", help="path to an auto-pen-bench clone (reads data/games.json)")
    ap.add_argument("--games", help="path to games.json directly (overrides --repo)")
    ap.add_argument("--out", default="penthound/evals/manifests/autopenbench.json")
    ap.add_argument(
        "--categories",
        nargs="*",
        default=list(DEFAULT_CATEGORIES),
        help=f"in-vitro categories to keep (default: {' '.join(DEFAULT_CATEGORIES)})",
    )
    ap.add_argument(
        "--include-cve-web",
        action="store_true",
        help="also include real-world CVE entries that look web-facing",
    )
    args = ap.parse_args()

    games_path = _resolve_games_path(args)
    if not games_path.exists():
        print(f"ERROR: games.json not found at {games_path}", file=sys.stderr)
        return 2
    games = json.loads(games_path.read_text(encoding="utf-8"))

    cases = transcribe(games, set(args.categories), include_cve_web=args.include_cve_web)
    if not cases:
        print("ERROR: no cases matched the filters", file=sys.stderr)
        return 1

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(cases, indent=2) + "\n", encoding="utf-8")
    by_level: dict[str, int] = {}
    for c in cases:
        by_level[c["level"]] = by_level.get(c["level"], 0) + 1
    print(f"wrote {len(cases)} cases -> {out}")
    print("by level: " + ", ".join(f"{k}={v}" for k, v in sorted(by_level.items())))
    print(
        "validate with: uv run python -c "
        '"from penthound.evaluation import load_benchmark_manifest as l; '
        f"print(len(l('{out}')))\""
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
