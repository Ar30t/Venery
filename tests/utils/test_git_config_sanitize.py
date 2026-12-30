from pathlib import Path
from unittest.mock import patch

from penthound.utils.scan import (
    public_repo_url,
    sanitize_git_repository_credentials,
)


def test_public_repo_url_strips_https_credentials() -> None:
    url = public_repo_url("https://x-access-token:secret@github.com/org/repo.git")
    assert url == "https://github.com/org/repo.git"
    assert "secret" not in url
    assert "x-access-token" not in url


def test_public_repo_url_ssh_to_clean_https() -> None:
    url = public_repo_url("git@github.com:org/repo.git")
    assert url == "https://github.com/org/repo.git"


def test_public_repo_url_already_clean() -> None:
    original = "https://github.com/org/repo.git"
    assert public_repo_url(original) == original


def _write_git_config(repo_path: Path, remote_url: str) -> None:
    git_dir = repo_path / ".git"
    git_dir.mkdir(parents=True)
    (git_dir / "config").write_text(
        f'[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = {remote_url}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n',
        encoding="utf-8",
    )


def test_sanitize_git_repository_credentials_scrubs_origin(tmp_path: Path) -> None:
    repo_path = tmp_path / "repo"
    repo_path.mkdir()
    token_url = "https://x-access-token:super-secret@github.com/org/repo.git"
    _write_git_config(repo_path, token_url)

    with patch("penthound.utils.scan._run_git_command") as mock_git:
        mock_git.return_value.returncode = 0
        sanitize_git_repository_credentials(
            repo_path, "https://github.com/org/repo.git"
        )

    config_text = (repo_path / ".git" / "config").read_text(encoding="utf-8")
    assert "super-secret" not in config_text
    assert "x-access-token" not in config_text
    assert "https://github.com/org/repo.git" in config_text

    set_url_calls = [
        call
        for call in mock_git.call_args_list
        if call[0][1] == ["remote", "set-url", "origin", "https://github.com/org/repo.git"]
    ]
    assert set_url_calls


def test_sanitize_git_repository_credentials_scrubs_submodule_config(tmp_path: Path) -> None:
    repo_path = tmp_path / "repo"
    repo_path.mkdir()
    _write_git_config(
        repo_path,
        "https://x-access-token:secret@github.com/org/repo.git",
    )

    submodule_config = repo_path / ".git" / "modules" / "sub" / "config"
    submodule_config.parent.mkdir(parents=True)
    submodule_config.write_text(
        '[remote "origin"]\n\turl = https://oauth2:gl-secret@gitlab.com/group/sub.git\n',
        encoding="utf-8",
    )

    with patch("penthound.utils.scan._run_git_command") as mock_git:
        mock_git.return_value.returncode = 0
        sanitize_git_repository_credentials(
            repo_path, "https://github.com/org/repo.git"
        )

    sub_text = submodule_config.read_text(encoding="utf-8")
    assert "gl-secret" not in sub_text
    assert "oauth2" not in sub_text
    assert "https://gitlab.com/group/sub.git" in sub_text
