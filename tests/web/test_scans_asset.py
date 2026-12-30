"""Asset-key derivation for the scan -> store sync.

A CI-triggered scan targets ``https://host/org/repo.git`` (the workflow appends
``.git`` to force repository classification for private repos), while the UI and
Lymer key the same repo by the plain ``https://host/org/repo``. Both must
resolve to ONE asset or the Lymer <-> Penthound correlation loop never joins.
"""

from __future__ import annotations

import pytest

from penthound.web.api.scans import _normalize_repo_identifier, _scan_asset


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://github.com/org/repo.git", "https://github.com/org/repo"),
        ("https://github.com/org/repo", "https://github.com/org/repo"),
        ("https://github.com/org/repo.git/", "https://github.com/org/repo"),
        ("https://github.com/org/repo/", "https://github.com/org/repo"),
        ("  https://github.com/org/repo.git  ", "https://github.com/org/repo"),
        ("git@github.com:org/repo.git", "git@github.com:org/repo"),
    ],
)
def test_normalize_repo_identifier(raw: str, expected: str) -> None:
    assert _normalize_repo_identifier(raw) == expected


def _repo_detail(target_repo: str) -> dict:
    return {
        "run_name": "my-run",
        "scan_config": {
            "targets": [{"type": "repository", "details": {"target_repo": target_repo}}]
        },
    }


def test_scan_asset_repo_dotgit_and_plain_resolve_to_same_identifier() -> None:
    """The workflow's `.git` target and the UI's plain URL must key the same asset."""
    kind_g, ident_g, _ = _scan_asset(_repo_detail("https://github.com/org/repo.git"))
    kind_p, ident_p, _ = _scan_asset(_repo_detail("https://github.com/org/repo"))
    assert kind_g == kind_p == "repo"
    assert ident_g == ident_p == "https://github.com/org/repo"


def test_scan_asset_url_target_unchanged() -> None:
    detail = {
        "run_name": "r",
        "scan_config": {
            "targets": [
                {"type": "web_application", "details": {"target_url": "https://staging.example.com"}}
            ]
        },
    }
    kind, ident, _ = _scan_asset(detail)
    assert kind == "url"
    assert ident == "https://staging.example.com"


def test_scan_asset_no_targets_returns_none() -> None:
    assert _scan_asset({"scan_config": {"targets": []}}) is None
