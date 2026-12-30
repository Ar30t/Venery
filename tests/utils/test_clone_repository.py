import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from penthound.utils.scan import (
    RepositoryCloneError,
    clone_repository,
    derive_repo_base_name,
    resolve_local_code_path,
)


@pytest.fixture
def git_run(tmp_path, monkeypatch):
    """Record git invocations instead of running them, with clones under tmp_path."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    with patch("penthound.utils.scan.subprocess.run") as mock_run:
        yield mock_run


def _resolve_to(monkeypatch, *addresses: str) -> None:
    monkeypatch.setattr(
        "penthound.utils.scan.socket.getaddrinfo",
        lambda *_a, **_k: [(0, 0, 0, "", (address, 443)) for address in addresses],
    )


@pytest.mark.parametrize(
    "url",
    [
        "/etc",
        "file:///srv/repo/.git",
        "ssh://host/org/repo.git",
        "git://host/org/repo.git",
        "ext::sh -c id",
        "--upload-pack=touch x",
        "https://evil.example\\@127.0.0.1/org/repo",
        "https://127%2e0.0.1/org/repo",
    ],
)
def test_clone_rejects_unsupported_urls(git_run, url: str) -> None:
    with pytest.raises(ValueError, match="Unsupported repository URL"):
        clone_repository(url, "run")
    git_run.assert_not_called()


@pytest.mark.parametrize(
    "addresses",
    [
        ["127.0.0.1"],
        ["10.0.0.5"],
        ["169.254.169.254"],
        ["::1"],
        ["::ffff:169.254.169.254"],
        ["93.184.215.14", "10.0.0.5"],
    ],
)
def test_clone_rejects_hosts_with_private_addresses(git_run, monkeypatch, addresses) -> None:
    _resolve_to(monkeypatch, *addresses)
    with pytest.raises(ValueError, match="non-public address"):
        clone_repository("https://rebind.example/org/repo", "run")
    git_run.assert_not_called()


def test_clone_pins_public_untrusted_host(git_run, monkeypatch) -> None:
    _resolve_to(monkeypatch, "93.184.215.14")
    clone_repository("https://git.example/org/repo", "run", pat="token")
    args = git_run.call_args[0][0]
    assert "http.followRedirects=false" in args
    assert "http.curloptResolve=git.example:443:93.184.215.14" in args
    assert not any("token" in arg for arg in args)


def test_clone_allows_trusted_private_host(git_run, monkeypatch) -> None:
    monkeypatch.setenv("PENTHOUND_GIT_HOSTS", "git.corp.example")
    _resolve_to(monkeypatch, "10.0.0.5")
    clone_repository("https://git.corp.example/org/repo", "run", pat="token")
    assert any("token@git.corp.example" in arg for arg in git_run.call_args[0][0])


@pytest.mark.parametrize("name", [".", "..", "../other-run"])
def test_clone_never_deletes_outside_its_run_dir(git_run, tmp_path: Path, name: str) -> None:
    other = tmp_path / "penthound_repos" / "other-run" / "repo"
    other.mkdir(parents=True)
    with pytest.raises(ValueError, match="Invalid clone directory"):
        clone_repository("https://github.com/org/repo", "run", name)
    assert other.is_dir()


@pytest.mark.parametrize(
    "url", ["https://github.com/org/..", "https://github.com/org/...git", "git@github.com:org/."]
)
def test_dot_repo_names_are_replaced(url: str) -> None:
    assert derive_repo_base_name(url) == "target"


def test_local_code_path_is_confined_to_root(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "code"
    (root / "app").mkdir(parents=True)
    (root / ".penthound").mkdir()
    (tmp_path / "code-private").mkdir()
    (root / "link").symlink_to(tmp_path / "code-private")
    monkeypatch.setenv("HOME", str(root))
    monkeypatch.setenv("PENTHOUND_LOCAL_CODE_ROOT", str(root))

    assert resolve_local_code_path(str(root / "app")) == str((root / "app").resolve())
    for outside in (tmp_path, tmp_path / "code-private", root / "link", root / ".." / "x"):
        with pytest.raises(ValueError, match="must be inside"):
            resolve_local_code_path(str(outside))
    for private in (root, root / ".penthound"):
        with pytest.raises(ValueError, match="holds server credentials"):
            resolve_local_code_path(str(private))


def test_clone_repository_raises_on_git_failure(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setattr(
        "penthound.utils.scan.shutil.which",
        lambda _: "/usr/bin/git",
    )

    with patch("penthound.utils.scan.subprocess.run") as mock_run:
        mock_run.side_effect = __import__("subprocess").CalledProcessError(
            128, "git", stderr="authentication failed"
        )
        with pytest.raises(RepositoryCloneError) as exc_info:
            clone_repository(
                "https://github.com/private/repo",
                "test-run",
                pat=None,
            )
        assert "Could not clone" in str(exc_info.value)
        assert exc_info.value.stderr == "authentication failed"


def test_clone_repository_success(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setattr(
        "penthound.utils.scan.shutil.which",
        lambda _: "/usr/bin/git",
    )

    with patch("penthound.utils.scan.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0)
        path = clone_repository(
            "https://github.com/org/repo",
            "run-ok",
            dest_name="repo",
            pat="token",
            branch="main",
            shallow=True,
        )
        assert path.endswith("repo")
        args = mock_run.call_args[0][0]
        assert args[0] == "/usr/bin/git"
        assert "-c" in args
        assert "credential.helper=" in args
        assert "--depth" in args
        assert "--branch" in args
        assert "main" in args
