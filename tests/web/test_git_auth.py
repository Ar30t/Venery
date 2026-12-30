import pytest

from penthound.utils.scan import build_authenticated_repo_url, public_repo_url


def test_build_authenticated_repo_url_github() -> None:
    url = build_authenticated_repo_url("https://github.com/org/repo", "secret-token")
    assert "x-access-token:secret-token@github.com" in url
    assert url.endswith("/org/repo.git")
    assert "secret-token" not in url.replace("x-access-token:secret-token@", "")


def test_build_authenticated_repo_url_gitlab() -> None:
    url = build_authenticated_repo_url("https://gitlab.com/group/project.git", "gl-token")
    assert "oauth2:gl-token@gitlab.com" in url


def test_build_authenticated_repo_url_no_pat() -> None:
    original = "https://github.com/org/repo"
    assert build_authenticated_repo_url(original, None) == original


def test_build_authenticated_repo_url_existing_credentials() -> None:
    original = "https://user:pass@github.com/org/repo.git"
    assert build_authenticated_repo_url(original, "ignored") == original


def test_build_authenticated_repo_url_ssh_with_pat() -> None:
    url = build_authenticated_repo_url("git@github.com:org/repo.git", "pat123")
    assert url.startswith("https://")
    assert "x-access-token:pat123@github.com" in url
    assert "org/repo.git" in url


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/org/repo",
        "http://github.com/org/repo",
        "https://github.com.evil.example/org/repo",
        "https://evil.example/github.com/repo",
        "git@evil.example:org/repo.git",
    ],
)
def test_pat_is_not_sent_to_untrusted_remotes(url: str) -> None:
    assert "secret-token" not in build_authenticated_repo_url(url, "secret-token")


def test_pat_is_sent_to_configured_host(monkeypatch) -> None:
    monkeypatch.setenv("PENTHOUND_GIT_HOSTS", "git.corp.example")
    assert "secret-token" in build_authenticated_repo_url(
        "https://git.corp.example/org/repo", "secret-token"
    )
    assert "secret-token" not in build_authenticated_repo_url(
        "https://github.com/org/repo", "secret-token"
    )


def test_public_repo_url_strips_pat_from_authenticated_url() -> None:
    auth = build_authenticated_repo_url("https://github.com/org/repo", "secret-token")
    public = public_repo_url(auth)
    assert public == "https://github.com/org/repo.git"
    assert "secret-token" not in public
