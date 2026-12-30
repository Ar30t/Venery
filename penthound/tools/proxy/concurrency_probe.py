"""First-class concurrency primitives for race-condition / TOCTOU PoCs.

These are pre-imported into every ``python_action`` session (see
``penthound/tools/python/python_instance.py``) so the exploiting agent no longer
re-derives thread barriers, connection warming, and last-byte socket
synchronization by hand in every scan — the historical reason tight-window
races were unreliable. Two primitives, pick by how tight the window is:

- :func:`race_burst` — fire ``n`` identical requests concurrently behind a thread
  barrier (wide windows; uses ``requests`` and therefore routes through the
  system proxy like the rest of the toolkit).
- :func:`race_lastbyte` — raw-socket HTTP/1.1 last-byte synchronization straight
  to the target (tight windows; bypasses the proxy for far lower jitter). Pure
  stdlib, no extra dependencies.

Both return a summary dict with a status ``Counter``, the success count, and
``max_spread_ms`` (the send-time jitter across connections — lower is tighter).
For a ``race_divergence`` PoC, print ``attack_success=<summary['successes']>``
so the verifier can prove the concurrent over-success. ``race_fired`` is a
convenience flag for ``successes > 1``.
"""

from __future__ import annotations

import contextlib
import socket
import ssl
import threading
import time
from collections import Counter
from typing import Any

import requests


# Status codes treated as a "success" by default. Override per call when the
# target signals success differently (e.g. a 302 redirect after a state change).
_DEFAULT_SUCCESS: tuple[int, ...] = (200, 201, 202, 204)


def _status_from_line(line: str) -> int | None:
    """Parse the numeric status from an HTTP status line, e.g. ``HTTP/1.1 200 OK``."""
    parts = line.split(" ", 2)
    if len(parts) >= 2 and parts[1].isdigit():
        return int(parts[1])
    return None


def summarize_burst(
    status_codes: list[int | None],
    send_times: list[float],
    success_statuses: tuple[int, ...] = _DEFAULT_SUCCESS,
    errors: int = 0,
) -> dict[str, Any]:
    """Aggregate a concurrent burst into a machine-checkable summary.

    ``send_times`` are per-request monotonic send timestamps; ``max_spread_ms`` is
    the spread between the earliest and latest send (the synchronization jitter).
    Kept as a pure function so the aggregation is unit-testable without network I/O.
    """
    counter: Counter[str] = Counter(str(s) for s in status_codes if s is not None)
    successes = sum(1 for s in status_codes if s in success_statuses)
    spread_ms = (max(send_times) - min(send_times)) * 1000.0 if len(send_times) >= 2 else 0.0
    return {
        "n": len(status_codes),
        "statuses": dict(counter),
        "successes": successes,
        "success_statuses": list(success_statuses),
        "max_spread_ms": round(spread_ms, 3),
        "race_fired": successes > 1,
        "errors": errors,
    }


def race_burst(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: Any = None,
    n: int = 20,
    timeout: float = 15.0,
    success_statuses: tuple[int, ...] = _DEFAULT_SUCCESS,
    warm: bool = True,
) -> dict[str, Any]:
    """Fire ``n`` identical requests concurrently behind a barrier (wide windows).

    All threads block on a :class:`threading.Barrier` and release together, so the
    requests leave at nearly the same instant. Routes through ``requests`` (hence
    the system proxy) — simplest and reliable for wide race windows; escalate to
    :func:`race_lastbyte` for tight ones. Returns :func:`summarize_burst`.
    """
    headers = headers or {}
    if warm:
        # Prime DNS / TLS / proxy so per-thread jitter isn't dominated by setup cost.
        with contextlib.suppress(Exception):
            requests.request(method, url, headers=headers, data=body, timeout=timeout)

    barrier = threading.Barrier(n)
    status_codes: list[int | None] = [None] * n
    send_times: list[float] = [0.0] * n
    error_lock = threading.Lock()
    errors = 0

    def fire(i: int) -> None:
        nonlocal errors
        barrier.wait()
        send_times[i] = time.monotonic()
        try:
            resp = requests.request(method, url, headers=headers, data=body, timeout=timeout)
            status_codes[i] = resp.status_code
        except Exception:  # noqa: BLE001 - a failed request is an error, not a success
            with error_lock:
                errors += 1

    threads = [threading.Thread(target=fire, args=(i,)) for i in range(n)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=timeout + 5)

    return summarize_burst(status_codes, send_times, success_statuses, errors)


def _build_raw_request(
    method: str, path: str, host: str, headers: dict[str, str], body: str
) -> tuple[bytes, bytes]:
    """Serialize a minimal HTTP/1.1 request into ``(head, last_byte)`` for last-byte
    synchronization. Sets an explicit ``Content-Length`` and keep-alive so the server
    blocks on the body until the final byte is released."""
    hdrs = dict(headers)
    hdrs.setdefault("Content-Type", "application/json")
    hdrs["Content-Length"] = str(len(body.encode()))
    hdrs.setdefault("Connection", "keep-alive")
    header_block = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n" + "".join(
        f"{k}: {v}\r\n" for k, v in hdrs.items()
    )
    data = (header_block + "\r\n" + body).encode("latin1")
    return data[:-1], data[-1:]


def race_lastbyte(
    path: str,
    host: str,
    port: int = 443,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    body: str = "",
    n: int = 20,
    tls: bool = True,
    timeout: float = 15.0,
    success_statuses: tuple[int, ...] = _DEFAULT_SUCCESS,
) -> dict[str, Any]:
    """Raw-socket last-byte synchronization straight to the target (tight windows).

    Opens ``n`` connections, sends each request except its final byte (the server
    then blocks waiting for the body to complete), then releases the last byte on
    every connection simultaneously behind a barrier. Bypasses the system proxy for
    far lower jitter than threaded ``requests``. Pure stdlib. Connections that fail
    to establish are counted as errors and the burst proceeds with the rest.
    Returns :func:`summarize_burst`.
    """
    head, tail = _build_raw_request(method, path, host, headers or {}, body)

    ctx: ssl.SSLContext | None = None
    if tls:
        ctx = ssl.create_default_context()
        # PoC targets are frequently self-signed labs; the caller opts out with tls=False.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    socks: list[socket.socket] = []
    connect_errors = 0
    for _ in range(n):
        try:
            raw = socket.create_connection((host, port), timeout=timeout)
            sock = ctx.wrap_socket(raw, server_hostname=host) if ctx is not None else raw
            sock.sendall(head)  # server now blocks awaiting the final byte
            socks.append(sock)
        except OSError:
            connect_errors += 1

    m = len(socks)
    if m == 0:
        return summarize_burst([], [], success_statuses, errors=connect_errors)

    barrier = threading.Barrier(m)
    status_codes: list[int | None] = [None] * m
    send_times: list[float] = [0.0] * m
    error_lock = threading.Lock()
    send_errors = 0

    def finish(i: int, sock: socket.socket) -> None:
        nonlocal send_errors
        barrier.wait()
        send_times[i] = time.monotonic()
        try:
            sock.sendall(tail)  # release the final bytes together
            first_line = sock.recv(2048).decode("latin1", "replace").split("\r\n", 1)[0]
            status_codes[i] = _status_from_line(first_line)
        except OSError:
            with error_lock:
                send_errors += 1
        finally:
            with contextlib.suppress(OSError):
                sock.close()

    threads = [threading.Thread(target=finish, args=(i, s)) for i, s in enumerate(socks)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=timeout + 5)

    return summarize_burst(status_codes, send_times, success_statuses, connect_errors + send_errors)
