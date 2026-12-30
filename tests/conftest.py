"""Pytest configuration and shared fixtures for Penthound tests."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest


# Settings, API keys and the findings store live under ~/.penthound, and some of those
# paths are resolved when the app is imported. Redirect HOME before any test module
# loads so the suite can never read or overwrite the developer's real files.
_SESSION_HOME = tempfile.TemporaryDirectory(prefix="penthound-test-home-")
os.environ["HOME"] = _SESSION_HOME.name


@pytest.fixture(autouse=True)
def isolate_home(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """Give each test its own HOME so saved settings don't carry over between tests."""
    monkeypatch.setenv("HOME", str(tmp_path_factory.mktemp("home")))


@pytest.fixture(autouse=True)
def isolate_penthound_runs(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep test Tracers from writing empty dirs into the repo's penthound_runs/."""
    monkeypatch.setenv("PENTHOUND_TELEMETRY", "0")
    monkeypatch.setenv("PENTHOUND_OTEL_TELEMETRY", "0")
    monkeypatch.setenv("PENTHOUND_POSTHOG_TELEMETRY", "0")
    monkeypatch.chdir(tmp_path)
