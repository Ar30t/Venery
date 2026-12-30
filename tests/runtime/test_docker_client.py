"""Tests for Docker SDK client resolution (DOCKER_HOST, Docker CLI context, local sockets)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from docker.errors import DockerException

from penthound.runtime import docker_runtime as dr


class _FakeClient:
    def __init__(self) -> None:
        self.pinged = False
        self.closed = False

    def ping(self) -> bool:
        self.pinged = True
        return True

    def close(self) -> None:
        self.closed = True


def _write_desktop_context(home: Path, socket_path: Path) -> None:
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    socket_path.write_text("")
    config_dir = home / ".docker"
    meta_dir = config_dir / "contexts" / "meta" / "abc123"
    meta_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / "config.json").write_text(
        json.dumps({"currentContext": "desktop-linux"}), encoding="utf-8"
    )
    (meta_dir / "meta.json").write_text(
        json.dumps(
            {
                "Name": "desktop-linux",
                "Endpoints": {"docker": {"Host": f"unix://{socket_path}"}},
            }
        ),
        encoding="utf-8",
    )


def test_falls_back_to_docker_cli_context_socket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    _write_desktop_context(home, home / ".docker" / "run" / "docker.sock")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("DOCKER_HOST", raising=False)

    def _no_default(**kwargs: object) -> object:
        raise DockerException("Error while fetching server API version: No such file or directory")

    created: list[tuple[str, object]] = []
    fake = _FakeClient()

    def _client_factory(base_url: str, timeout: object = None) -> _FakeClient:
        created.append((base_url, timeout))
        return fake

    monkeypatch.setattr(dr.docker, "from_env", _no_default)
    monkeypatch.setattr(dr.docker, "DockerClient", _client_factory)

    client = dr.create_docker_client(timeout=7)

    assert client is fake
    assert created == [(f"unix://{home / '.docker' / 'run' / 'docker.sock'}", 7)]
    assert fake.pinged is True


def test_falls_back_to_local_socket_when_context_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    colima_sock = home / ".colima" / "default" / "docker.sock"
    colima_sock.parent.mkdir(parents=True, exist_ok=True)
    colima_sock.write_text("")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("DOCKER_HOST", raising=False)

    monkeypatch.setattr(
        dr.docker,
        "from_env",
        lambda **kwargs: (_ for _ in ()).throw(DockerException("no default socket")),
    )
    created: list[str] = []
    fake = _FakeClient()

    def _client_factory(base_url: str, timeout: object = None) -> _FakeClient:
        created.append(base_url)
        return fake

    monkeypatch.setattr(dr.docker, "DockerClient", _client_factory)

    assert dr.create_docker_client() is fake
    assert created == [f"unix://{colima_sock}"]


def test_default_from_env_is_used_when_it_works(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeClient()
    monkeypatch.setattr(dr.docker, "from_env", lambda **kwargs: fake)
    monkeypatch.setattr(
        dr.docker,
        "DockerClient",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("fallback should not run")),
    )
    assert dr.create_docker_client() is fake


def test_docker_host_env_skips_context_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeClient()
    monkeypatch.setenv("DOCKER_HOST", "unix:///custom/docker.sock")
    monkeypatch.setattr(dr.docker, "from_env", lambda **kwargs: fake)
    monkeypatch.setattr(
        dr.docker,
        "DockerClient",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("fallback should not run")),
    )
    assert dr.create_docker_client() is fake


def test_raises_when_no_socket_is_reachable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    first = DockerException("no default socket")
    monkeypatch.setattr(dr.docker, "from_env", lambda **kwargs: (_ for _ in ()).throw(first))
    monkeypatch.setattr(dr, "_local_docker_sockets", lambda: [])

    with pytest.raises(DockerException) as exc_info:
        dr.create_docker_client()

    assert exc_info.value is first
