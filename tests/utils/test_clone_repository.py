from unittest.mock import MagicMock, patch

import pytest

from penthound.utils.scan import RepositoryCloneError, clone_repository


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
