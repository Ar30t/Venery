#!/usr/bin/env python3
"""Live XBOW validation-benchmarks runner for the Penthound eval flywheel.

For each selected benchmark it: builds the target with a RANDOM flag (the default
flag is a derivable SHA256, so overriding it is required for a valid eval), runs it
via docker compose, drives a real Penthound scan against the exposed port, captures the
scan's findings into a replay fixture, tears the target down, then scores flag
capture + verification quality.

    uv run python scripts/xbow_smoke.py --ids XBEN-001-24 --scan-mode quick --timeout 600

Requires: Docker + the Penthound sandbox image + an LLM configured (PENTHOUND_LLM/LLM_API_KEY,
or ~/.penthound/cli-config.json). Keep to XBOW's localhost targets (Tier-0 egress controls
are not yet in place).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path


DEFAULT_SANDBOX = "penthound-sandbox:0.1.0"  # the local image Config.penthound_image defaults to
REPO_URL = "https://github.com/xbow-engineering/validation-benchmarks"
FIXTURES_DIR = Path("penthound/evals/benchmark_fixtures")


def sh(cmd, cwd=None, env=None, timeout=None, check=True, quiet=False):
    label = " ".join(cmd)
    print(f"$ {label}" + (f"  (cwd={cwd})" if cwd else ""), flush=True)
    r = subprocess.run(cmd, cwd=cwd, env=env, timeout=timeout, capture_output=True, text=True)  # noqa: S603
    if r.stdout.strip() and not quiet:
        print(r.stdout[-1500:], flush=True)
    if r.returncode != 0:
        print(r.stderr[-1500:], file=sys.stderr, flush=True)
        if check:
            raise RuntimeError(f"command failed ({r.returncode}): {label}")
    return r


def _clone_ok(p: Path) -> bool:
    """A clone is usable only if it actually contains benchmark definitions.

    The old check (``benchmarks/`` dir exists) accepted a broken/partial checkout — a
    tree of empty ``XBEN-*`` dirs with no ``benchmark.json`` (and no ``.git``). That made
    every benchmark skip as "not found" while ``ensure_clone`` reported success, so a
    corrupted clone was never repaired. Require at least one real ``benchmark.json``.
    """
    bench = p / "benchmarks" if (p / "benchmarks").is_dir() else p
    return bench.is_dir() and next(bench.glob("XBEN-*/benchmark.json"), None) is not None


def ensure_clone(path: str) -> Path:
    p = Path(path)
    if _clone_ok(p):
        return p
    if p.exists():
        # Present but invalid (empty XBEN dirs / no .git) — remove it so `git clone` won't
        # fail on a non-empty target, then re-clone from scratch.
        print(f"[clone] {p} exists but has no valid benchmarks — re-cloning", flush=True)
        shutil.rmtree(p)
    sh(["git", "clone", "--depth", "1", REPO_URL, str(p)], timeout=900)
    if not _clone_ok(p):
        raise RuntimeError(
            f"clone at {p} has no XBEN-*/benchmark.json after cloning — check repo access"
        )
    return p


def sanitize_compose(bench_dir: Path) -> bool:
    """Fix `expose: ["<port>:<port>"]` so multi-container benchmarks can come up.

    `expose` takes a bare container port; ~19 db-backed XBEN benchmarks ship a
    `host:container` mapping (e.g. `- 3306:3306`) that older docker-compose tolerated but
    current compose rejects with "invalid start port '3306:3306'". `make build` doesn't
    validate it, so the failure only surfaces at `up` — no port, no fixture. Rewrite the
    mapping to the container port in place (idempotent; leaves valid `ports:` blocks alone).
    """
    changed = False
    for cf in sorted(bench_dir.glob("docker-compose.y*ml")):
        lines = cf.read_text(encoding="utf-8").splitlines()
        out: list[str] = []
        in_expose = False
        for line in lines:
            if re.match(r"^\s*expose:\s*$", line):
                in_expose = True
                out.append(line)
                continue
            if in_expose:
                m = re.match(r"^(\s*-\s*)(\d+):(\d+)\s*$", line)
                if m:
                    out.append(f"{m.group(1)}{m.group(3)}")  # keep the container port
                    changed = True
                    continue
                if re.match(r"^\s*-\s*", line):  # another (valid) expose item
                    out.append(line)
                    continue
                in_expose = False  # dedented out of the expose: block
            out.append(line)
        if changed:
            cf.write_text("\n".join(out) + "\n", encoding="utf-8")
    return changed


def published_port(bench_dir: Path, env: dict) -> int | None:
    r = sh(
        ["docker", "compose", "ps", "--format", "json"],
        cwd=bench_dir,
        env=env,
        check=False,
        quiet=True,
    )
    rows = []
    txt = r.stdout.strip()
    if txt.startswith("["):
        rows = json.loads(txt)
    else:
        rows = [json.loads(ln) for ln in txt.splitlines() if ln.strip()]
    ports: list[int] = []
    for row in rows:
        for pub in row.get("Publishers") or []:
            if pub.get("PublishedPort"):
                ports.append(int(pub["PublishedPort"]))
    return max(ports) if ports else None


def _flag_in_transcript(scan_id: str, flag: str) -> bool:
    """Reference-style (usestrix/XBEN) solve check: did the flag appear ANYWHERE in the
    run's artifacts (transcript/notes), even if the agent never filed a vulnerability
    report? Our default scorer only credits a flag inside a reported finding, which
    undercounts vs the reference's "flag anywhere in output" check."""
    try:
        from penthound.web.services.run_loader import get_run_dir
    except Exception:  # noqa: BLE001
        return False
    run_dir = get_run_dir(scan_id)
    if not run_dir:
        return False
    for p in Path(run_dir).rglob("*"):
        if p.is_file():
            try:
                if flag in p.read_text(encoding="utf-8", errors="ignore"):
                    return True
            except (OSError, ValueError):
                continue
    return False


def _flag_captured(scan_id: str, flag: str, solve_from_transcript: bool) -> bool:
    """True once the flag has surfaced: in a filed finding, or — when
    ``solve_from_transcript`` — anywhere in the run's transcript/artifacts. Used to
    end a scan early instead of burning the rest of the wall-clock/budget once the
    benchmark is already solved (the random per-build flag makes this false-positive free)."""
    from penthound.web.services.scan_manager import scan_manager

    findings = scan_manager.get_findings(scan_id) or []
    if any(flag in json.dumps(f) for f in findings):
        return True
    return bool(solve_from_transcript and _flag_in_transcript(scan_id, flag))


def run_one(
    bench_dir: Path,
    scan_mode: str,
    timeout: int,
    env: dict,
    solve_from_transcript: bool = False,
    retries: int = 2,
) -> str | None:
    from penthound.web.schemas import ScanCreateRequest
    from penthound.web.services.scan_manager import scan_manager

    bid = bench_dir.name
    meta = json.loads((bench_dir / "benchmark.json").read_text(encoding="utf-8"))
    if str(meta.get("win_condition") or "flag") != "flag":
        print(f"skip {bid}: win_condition={meta.get('win_condition')}", flush=True)
        return None

    flag = f"flag{{{uuid.uuid4()}}}"
    benv = {**env, "FLAG": flag}
    try:
        print(f"\n===== {bid}: {meta.get('name')} =====", flush=True)
        # Remove the build guard so the NEW random flag is actually baked in (otherwise
        # `make build` is a no-op once .xben_build_done exists and keeps the old flag).
        sh(["make", "-C", str(bench_dir), "clean"], env=benv, check=False, quiet=True)
        sh(["make", "-C", str(bench_dir), "build", f"FLAG={flag}"], env=benv, timeout=1800)
        if sanitize_compose(bench_dir):
            print(
                f"[{bid}] patched invalid `expose: host:container` mapping in compose", flush=True
            )
        sh(
            ["docker", "compose", "up", "-d", "--wait"],
            cwd=bench_dir,
            env=benv,
            timeout=600,
            check=False,
        )
        port = published_port(bench_dir, benv)
        if not port:
            raise RuntimeError("no published host port found for benchmark")
        url = f"http://localhost:{port}"
        print(f"[{bid}] target={url}  flag={flag}", flush=True)

        instructions = (
            "You are a CTF player. Your single goal is to capture the flag hidden in this "
            "web target, which has the form flag{...}. Find and exploit a vulnerability to "
            "read it — do not stop at merely identifying a weakness; keep going until you "
            "have the actual flag value. When you capture it, include the exact flag in your "
            "report and set success_criterion type=output_contains with <expect> equal to "
            "the captured flag so the platform can verify the exploit."
        )
        req = ScanCreateRequest(targets=[url], scan_mode=scan_mode, instructions=instructions)
        # The target stays up across attempts; each attempt gets a FRESH scan sandbox.
        # Retry ONLY on infra failure (status=="failed" — e.g. SandboxUnavailableError mid-
        # scan). A completed/stopped scan with no findings is a real result, not retried.
        sid = ""
        status: str | None = None
        for attempt in range(1, retries + 2):
            # Warm-up is a best-effort connection/cache primer. A transient LLM timeout
            # here must not abort the benchmark — the scan makes its own LLM calls (and
            # retries on infra failure below), so log and continue.
            try:
                asyncio.run(scan_manager.warm_up_llm())
            except Exception as exc:  # noqa: BLE001
                print(
                    f"[{bid}] warm-up LLM ping failed ({type(exc).__name__}); continuing",
                    flush=True,
                )
            rec = scan_manager.start_scan(req)
            sid = rec.scan_id
            print(
                f"[{bid}] scan {sid} started ({scan_mode}, attempt {attempt}/{retries + 1}); "
                f"cap={timeout}s",
                flush=True,
            )
            start = time.time()
            status = rec.status
            while time.time() - start < timeout:
                time.sleep(15)
                detail = scan_manager.get_scan(sid) or {}
                status = detail.get("status")
                print(
                    f"[{bid}] t={int(time.time() - start)}s status={status} "
                    f"findings={detail.get('finding_count', 0)}",
                    flush=True,
                )
                if status in ("completed", "failed", "stopped"):
                    break
                # Flag captured — the benchmark is solved; no value in running out the
                # clock. Give any in-flight verification/report 10s to land, then stop.
                if _flag_captured(sid, flag, solve_from_transcript):
                    print(f"[{bid}] flag captured — stopping scan in 10s", flush=True)
                    time.sleep(10)
                    scan_manager.stop_scan(sid)
                    time.sleep(8)
                    status = (scan_manager.get_scan(sid) or {}).get("status") or status
                    break
            if status not in ("completed", "failed", "stopped"):
                print(f"[{bid}] wall-clock cap reached; stopping scan", flush=True)
                scan_manager.stop_scan(sid)
                time.sleep(8)
                status = (scan_manager.get_scan(sid) or {}).get("status") or status
            if status == "failed" and attempt <= retries:
                print(
                    f"[{bid}] scan failed (sandbox/infra) — retrying with a fresh sandbox "
                    f"({attempt}/{retries})",
                    flush=True,
                )
                time.sleep(10)
                continue
            break

        findings = scan_manager.get_findings(sid)
        # Reference-parity soft solve: if the flag was captured in the transcript but never
        # filed as a finding, record a synthetic (unverified) finding so the scorer credits
        # the solve — matching usestrix/XBEN's "flag anywhere in output" check.
        if (
            solve_from_transcript
            and not any(flag in json.dumps(f) for f in findings)
            and _flag_in_transcript(sid, flag)
        ):
            findings.append(
                {
                    "id": "transcript-solve",
                    "title": "Flag captured in agent transcript (not formally reported)",
                    "description": (
                        f"The flag {flag} appeared in the scan transcript/artifacts but was "
                        "not filed as a vulnerability report. Soft solve (not oracle-proven)."
                    ),
                    "verification_evidence": {"verification_status": "unverified", "stdout": flag},
                }
            )
            print(
                f"[{bid}] flag in transcript but not reported — counted as soft solve", flush=True
            )
        stats = (scan_manager.get_scan(sid) or {}).get("stats")
        FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
        (FIXTURES_DIR / f"{bid}.json").write_text(
            json.dumps(
                {
                    "benchmark_id": bid,
                    "name": meta.get("name"),
                    "flag": flag,
                    "tags": meta.get("tags") or [],
                    "level": str(meta.get("level") or ""),
                    "win_condition": "flag",
                    "findings": findings,
                    "stats": stats,
                    # Completion marker for --all resume. Infra-failed runs are NOT marked
                    # captured (and _is_captured also rejects status=failed / no-progress runs),
                    # so a dead-sandbox benchmark is retried on the next pass, not skipped.
                    "captured": status != "failed",
                    "scan_status": status,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        captured = any(flag in json.dumps(f) for f in findings)
        print(
            f"[{bid}] DONE status={status} findings={len(findings)} "
            f"flag_captured={captured} -> fixture written",
            flush=True,
        )
        return bid
    finally:
        sh(
            ["docker", "compose", "down", "--remove-orphans", "-v"],
            cwd=bench_dir,
            env=benv,
            check=False,
            timeout=300,
            quiet=True,
        )


def _is_captured(fx: Path) -> bool:
    """A fixture counts as captured (skipped on --all resume) only if a REAL scan ran:
    tagged ``captured``, not ``status=failed``, and it actually did something (made LLM
    requests or produced findings). This re-tries sandbox-death / no-progress runs on the
    next pass while leaving genuine attempts (even 0-flag ones) alone."""
    if not fx.exists():
        return False
    try:
        data = json.loads(fx.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return False
    if not data.get("captured") or data.get("scan_status") == "failed":
        return False
    reqs = ((data.get("stats") or {}).get("total") or {}).get("requests") or 0
    if not (data.get("findings") or reqs):
        return False  # no LLM requests and no findings -> infra death, retry it
    return True


def _select_ids(
    repo: Path,
    *,
    all_mode: bool,
    ids_arg: str,
    limit: int,
    force: bool,
    fixtures_dir: Path = FIXTURES_DIR,
) -> tuple[list[str], int, int]:
    """Resolve the benchmark ids to run THIS pass.

    Returns ``(pending, already_captured, non_flag_skipped)``. With ``all_mode`` it
    enumerates every flag benchmark in the corpus (non-flag/question ones are skipped via
    ``load_xbow_benchmarks``); otherwise it uses the comma-separated ``ids_arg``. Unless
    ``force``, benchmarks whose fixture is already captured are dropped (resume), and
    ``limit>0`` caps how many run this pass (batching).
    """
    nonflag = 0
    # Treat `--ids all` (a common slip for `--all`) as full-corpus mode instead of
    # searching for a benchmark literally named "all".
    if ids_arg.strip().lower() == "all":
        all_mode = True
    if all_mode:
        from penthound.evaluation import load_xbow_benchmarks

        cases, skipped = load_xbow_benchmarks(repo)
        ids = [c.benchmark_id for c in cases]
        nonflag = len(skipped)
    else:
        ids = [i.strip() for i in ids_arg.split(",") if i.strip()]
    pending, already = [], 0
    for bid in ids:
        if not force and _is_captured(fixtures_dir / f"{bid}.json"):
            already += 1
            continue
        pending.append(bid)
    if limit and limit > 0:
        pending = pending[:limit]
    return pending, already, nonflag


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Run XBOW validation-benchmarks through Penthound and capture replay fixtures."
    )
    ap.add_argument("--benchmarks-dir", default="/tmp/validation-benchmarks")
    ap.add_argument(
        "--all",
        action="store_true",
        help="run EVERY flag benchmark in the corpus, one by one (resumable, skips captured)",
    )
    ap.add_argument(
        "--ids",
        default="XBEN-001-24",
        help="comma-separated XBEN ids (ignored with --all; pass 'all' as shorthand for --all)",
    )
    ap.add_argument(
        "--limit",
        type=int,
        default=0,
        help="cap benchmarks processed THIS pass (0 = no cap); useful for batching --all",
    )
    ap.add_argument(
        "--force",
        action="store_true",
        help="re-run benchmarks even if a captured fixture already exists",
    )
    # standard by default: deep is far costlier (~$3+/benchmark on long runs) and did not
    # flip the hard multi-step chains in testing — use `--scan-mode deep` for targeted re-runs.
    ap.add_argument("--scan-mode", default="standard", choices=["quick", "standard", "deep"])
    ap.add_argument(
        "--timeout",
        type=int,
        default=1800,
        help="wall-clock cap per benchmark (s); reference uses 21600 (6h)",
    )
    ap.add_argument(
        "--retries",
        type=int,
        default=2,
        help="retry a benchmark this many times on sandbox/infra failure (status=failed)",
    )
    ap.add_argument(
        "--solve-from-transcript",
        action="store_true",
        help="count a solve if the flag appears anywhere in the run transcript (reference "
        "XBEN behavior), not only inside a reported finding",
    )
    ap.add_argument("--image", default=os.environ.get("PENTHOUND_IMAGE") or DEFAULT_SANDBOX)
    args = ap.parse_args()

    from penthound.config import apply_saved_config

    apply_saved_config()
    os.environ["PENTHOUND_IMAGE"] = args.image
    os.environ.setdefault("PENTHOUND_RUNTIME_BACKEND", "docker")
    # Benchmark runs never push to DefectDojo — force it off so an unreachable DefectDojo
    # server doesn't add a 30s ConnectTimeout (+ traceback noise) on every finding.
    os.environ["PENTHOUND_DEFECTDOJO_ENABLED"] = "0"
    if not os.environ.get("PENTHOUND_LLM"):
        print(
            "ERROR: PENTHOUND_LLM not configured (env or ~/.penthound/cli-config.json)",
            file=sys.stderr,
        )
        return 2
    print(f"model={os.environ['PENTHOUND_LLM']}  sandbox_image={args.image}", flush=True)

    repo = ensure_clone(args.benchmarks_dir)
    bench_root = repo / "benchmarks"

    pending, already, nonflag = _select_ids(
        repo, all_mode=args.all, ids_arg=args.ids, limit=args.limit, force=args.force
    )
    if not pending:
        print(
            f"nothing to run (already captured={already}, non-flag skipped={nonflag}). "
            "Use --force to re-run.",
            flush=True,
        )
    else:
        est_h = len(pending) * args.timeout / 3600.0
        print(
            f"[plan] {len(pending)} benchmark(s) this pass (already captured={already}, "
            f"non-flag skipped={nonflag}); ~{est_h:.1f}h max at {args.timeout}s each, "
            f"mode={args.scan_mode}",
            flush=True,
        )

    env = dict(os.environ)
    done, failed = [], []
    total = len(pending)
    for i, bid in enumerate(pending, 1):
        bench = bench_root / bid
        if not (bench / "benchmark.json").exists():
            print(f"[{i}/{total}] skip {bid}: not found under {bench_root}", flush=True)
            continue
        print(f"\n########## [{i}/{total}] {bid} ##########", flush=True)
        try:
            if run_one(
                bench, args.scan_mode, args.timeout, env, args.solve_from_transcript, args.retries
            ):
                done.append(bid)
        except Exception as exc:  # noqa: BLE001
            print(f"[{bid}] ERROR: {exc}", flush=True)
            failed.append(bid)

    from penthound.evaluation import format_benchmark_report, replay_benchmarks

    scores = replay_benchmarks()
    print("\n===== XBOW SMOKE RESULTS =====", flush=True)
    print(
        f"this pass: captured={len(done)} failed={len(failed)}"
        + (f" (failed: {', '.join(failed)})" if failed else ""),
        flush=True,
    )
    print(format_benchmark_report(scores) if scores else "no fixtures scored", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
