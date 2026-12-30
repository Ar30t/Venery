"""Tests for the race-condition concurrency primitives (race_burst / race_lastbyte)."""

from __future__ import annotations

import http.server
import socketserver
import threading

import pytest
import requests

from penthound.tools.proxy.concurrency_probe import (
    _status_from_line,
    race_burst,
    race_lastbyte,
    summarize_burst,
)


# --------------------------------------------------------------------------- #
# pure helpers
# --------------------------------------------------------------------------- #


def test_status_from_line() -> None:
    assert _status_from_line("HTTP/1.1 200 OK") == 200
    assert _status_from_line("HTTP/1.0 409 Conflict") == 409
    assert _status_from_line("garbage") is None
    assert _status_from_line("") is None


def test_summarize_burst_detects_over_success() -> None:
    # two 200s among four responses => the race fired.
    summary = summarize_burst([200, 200, 409, 409], [1.000, 1.001, 1.002, 1.0005])
    assert summary["n"] == 4
    assert summary["successes"] == 2
    assert summary["race_fired"] is True
    assert summary["statuses"] == {"200": 2, "409": 2}
    # spread is (max - min) * 1000 ms == (1.002 - 1.000) * 1000 == 2.0 ms
    assert summary["max_spread_ms"] == pytest.approx(2.0, abs=1e-6)


def test_summarize_burst_no_over_success() -> None:
    summary = summarize_burst([200, 409, 409, 409], [0.0, 0.0])
    assert summary["successes"] == 1
    assert summary["race_fired"] is False


def test_summarize_burst_custom_success_statuses() -> None:
    # a 302 redirect can signal a successful state change on some targets.
    summary = summarize_burst([302, 302, 200], [0.0, 0.0, 0.0], success_statuses=(302,))
    assert summary["successes"] == 2
    assert summary["race_fired"] is True


def test_summarize_burst_counts_errors_and_ignores_none() -> None:
    summary = summarize_burst([200, None, None], [0.0, 0.0, 0.0], errors=2)
    assert summary["errors"] == 2
    assert summary["statuses"] == {"200": 1}  # None (failed) responses are not counted
    assert summary["successes"] == 1


# --------------------------------------------------------------------------- #
# race_burst (threaded, requests patched)
# --------------------------------------------------------------------------- #


class _FakeResp:
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code


def test_race_burst_all_success(monkeypatch: pytest.MonkeyPatch) -> None:
    def ok(*args: object, **kwargs: object) -> _FakeResp:
        return _FakeResp(200)

    monkeypatch.setattr(requests, "request", ok)
    result = race_burst("POST", "http://target/redeem", n=5, warm=False)
    assert result["n"] == 5
    assert result["successes"] == 5
    assert result["race_fired"] is True
    assert "max_spread_ms" in result


def test_race_burst_no_success(monkeypatch: pytest.MonkeyPatch) -> None:
    def conflict(*args: object, **kwargs: object) -> _FakeResp:
        return _FakeResp(409)

    monkeypatch.setattr(requests, "request", conflict)
    result = race_burst("POST", "http://target/redeem", n=5, warm=False)
    assert result["successes"] == 0
    assert result["race_fired"] is False
    assert result["statuses"] == {"409": 5}


def test_race_burst_counts_request_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: object, **kwargs: object) -> _FakeResp:
        raise requests.RequestException("connection refused")

    monkeypatch.setattr(requests, "request", boom)
    result = race_burst("POST", "http://target/redeem", n=3, warm=False)
    assert result["successes"] == 0
    assert result["errors"] == 3


# --------------------------------------------------------------------------- #
# race_lastbyte (raw-socket path against a real local server — the fixture)
# --------------------------------------------------------------------------- #


class _OkHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002, ARG002
        return  # silence test-server request logging


def test_race_lastbyte_against_local_server() -> None:
    """End-to-end raw-socket last-byte sync against a real (plaintext) HTTP server.

    Exercises connection setup, holding back the final byte, the barrier release,
    and status parsing — the parts that cannot be unit-tested in isolation."""
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _OkHandler)
    server.daemon_threads = True
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = race_lastbyte(
            "/redeem", host, port=port, tls=False, n=5, body='{"code":"x"}', timeout=5.0
        )
    finally:
        server.shutdown()
        server.server_close()

    assert result["n"] >= 1  # at least some connections completed
    assert result["successes"] >= 1  # the server answers 200
    assert "max_spread_ms" in result


def test_race_lastbyte_unreachable_target_is_all_errors() -> None:
    # Port 1 is not listening; every connection fails and is counted as an error,
    # and the summary is well-formed (no crash).
    result = race_lastbyte("/x", "127.0.0.1", port=1, tls=False, n=3, timeout=1.0)
    assert result["successes"] == 0
    assert result["errors"] == 3
    assert result["n"] == 0
