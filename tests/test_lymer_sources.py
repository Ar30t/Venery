"""Tests for Lymer source ingestion: pure parsers + mocked GitHub I/O."""

from __future__ import annotations

import sys

import pytest

from lymer import sources
from lymer.sources import (
    MAX_FILES,
    SourceError,
    _confluence_page_id,
    _gh_get,
    _is_infra,
    _is_interesting,
    _is_skipped,
    _parse_github_repo,
    _select_files,
    _strip_html,
    extract_pdf_text,
    fetch_github_code_context,
    fetch_github_file,
)
from venery.store import Store


class _FakeResp:
    """Minimal stand-in for requests.Response used by the source fetchers."""

    def __init__(
        self,
        *,
        json_data: object = None,
        text: str = "",
        status_code: int = 200,
        ok: bool = True,
    ) -> None:
        self._json_data = json_data
        self.text = text
        self.status_code = status_code
        self.ok = ok

    def json(self) -> object:
        return self._json_data


# --------------------------------------------------------------------------- #
# _parse_github_repo
# --------------------------------------------------------------------------- #
def test_parse_github_repo_https_url() -> None:
    assert _parse_github_repo("https://github.com/owner/repo") == ("owner", "repo")


def test_parse_github_repo_strips_git_suffix() -> None:
    assert _parse_github_repo("https://github.com/owner/repo.git") == ("owner", "repo")


def test_parse_github_repo_shorthand_and_extra_path() -> None:
    assert _parse_github_repo("owner/repo") == ("owner", "repo")
    assert _parse_github_repo("https://github.com/owner/repo/tree/main/x") == ("owner", "repo")


def test_parse_github_repo_rejects_incomplete() -> None:
    with pytest.raises(SourceError):
        _parse_github_repo("justone")


# --------------------------------------------------------------------------- #
# _is_interesting
# --------------------------------------------------------------------------- #
def test_is_interesting_matches_security_relevant_files() -> None:
    assert _is_interesting("src/auth/login.py") is True
    assert _is_interesting("Dockerfile") is True
    assert _is_interesting("README.md") is True


def test_is_interesting_skips_noise_and_irrelevant() -> None:
    assert _is_interesting("tests/test_foo.py") is False  # SKIP_DIRS "test"
    assert _is_interesting("node_modules/pkg/main.js") is False  # SKIP_DIRS
    assert _is_interesting("src/utils/helpers.py") is False  # no interesting pattern


# --------------------------------------------------------------------------- #
# _strip_html / _confluence_page_id
# --------------------------------------------------------------------------- #
def test_strip_html_removes_scripts_tags_and_unescapes() -> None:
    out = _strip_html("<p>Hello <b>world</b></p><script>alert(1)</script><br>Line2 &amp; more")
    assert "alert(1)" not in out  # script body removed
    assert "<b>" not in out  # tags stripped...
    assert "world" in out  # ...but text kept
    assert "&amp;" not in out  # entities unescaped...
    assert "&" in out  # ...to their character
    assert "Line2" in out


def test_confluence_page_id_extraction() -> None:
    assert _confluence_page_id("https://x.atlassian.net/wiki/spaces/E/pages/12345/Page") == "12345"
    assert _confluence_page_id("https://x.atlassian.net/wiki/home") is None


# --------------------------------------------------------------------------- #
# fetch_github_file — URL parsing error branches (no network)
# --------------------------------------------------------------------------- #
def test_fetch_github_file_requires_blob_url() -> None:
    with pytest.raises(SourceError):
        fetch_github_file("https://github.com/o/r/raw/main/file.py")


def test_fetch_github_file_requires_path() -> None:
    with pytest.raises(SourceError):
        fetch_github_file("https://github.com/o/r/blob/main")


# --------------------------------------------------------------------------- #
# extract_pdf_text (PdfReader mocked)
# --------------------------------------------------------------------------- #
class _FakePage:
    def __init__(self, text: str) -> None:
        self._text = text

    def extract_text(self) -> str:
        return self._text


def test_extract_pdf_text_joins_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Reader:
        def __init__(self, _stream: object) -> None:
            self.pages = [_FakePage("Hello"), _FakePage("World")]

    monkeypatch.setattr(sources, "PdfReader", _Reader)
    assert extract_pdf_text(b"%PDF-fake") == "Hello\n\nWorld"


def test_extract_pdf_text_empty_is_treated_as_scanned(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Reader:
        def __init__(self, _stream: object) -> None:
            self.pages = [_FakePage("   "), _FakePage("")]

    monkeypatch.setattr(sources, "PdfReader", _Reader)
    with pytest.raises(SourceError, match="scanned"):
        extract_pdf_text(b"%PDF-fake")


def test_extract_pdf_text_wraps_reader_errors() -> None:
    with pytest.raises(SourceError):
        extract_pdf_text(b"definitely not a pdf")


# --------------------------------------------------------------------------- #
# _gh_get — HTTP status mapping (requests.get mocked)
# --------------------------------------------------------------------------- #
def test_gh_get_maps_404(monkeypatch: pytest.MonkeyPatch) -> None:
    def _get(*a: object, **k: object) -> _FakeResp:
        return _FakeResp(status_code=404, ok=False, text="Not Found")

    monkeypatch.setattr(sources.requests, "get", _get)
    with pytest.raises(SourceError, match="not found"):
        _gh_get("/repos/o/r")


def test_gh_get_maps_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    def _get(*a: object, **k: object) -> _FakeResp:
        return _FakeResp(status_code=403, ok=False, text="API rate limit exceeded")

    monkeypatch.setattr(sources.requests, "get", _get)
    with pytest.raises(SourceError, match="rate limit"):
        _gh_get("/repos/o/r")


def test_gh_get_returns_ok_response(monkeypatch: pytest.MonkeyPatch) -> None:
    def _get(*a: object, **k: object) -> _FakeResp:
        return _FakeResp(text="body")

    monkeypatch.setattr(sources.requests, "get", _get)
    assert _gh_get("/repos/o/r").text == "body"


# --------------------------------------------------------------------------- #
# fetch_github_code_context — digest assembly + budget (network mocked)
# --------------------------------------------------------------------------- #
def _tree(*paths: str) -> dict:
    return {"truncated": False, "tree": [{"type": "blob", "path": p} for p in paths]}


def test_fetch_github_code_context_builds_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_gh_get(path: str, *, raw: bool = False) -> _FakeResp:
        if path == "/repos/o/r":
            return _FakeResp(
                json_data={"default_branch": "main", "description": "demo", "language": "Python"}
            )
        if path.startswith("/repos/o/r/git/trees/"):
            return _FakeResp(
                json_data=_tree("main.py", "src/auth/login.py", "tests/test_x.py", "README.md")
            )
        if path.startswith("/repos/o/r/contents/"):
            return _FakeResp(text=f"BODY::{path}")
        raise AssertionError(path)

    monkeypatch.setattr(sources, "_gh_get", fake_gh_get)
    digest = fetch_github_code_context("https://github.com/o/r")

    assert "# Repository: o/r" in digest
    assert "Primary language: Python" in digest
    assert "- tests/test_x.py" in digest  # tree listing shows every file
    assert "### main.py" in digest  # interesting file contents included
    assert "### src/auth/login.py" in digest
    assert "### tests/test_x.py" not in digest  # but test files are not fetched
    assert "BODY::" in digest


def test_fetch_github_code_context_respects_char_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sources, "MAX_FILE_CHARS", 40)
    monkeypatch.setattr(sources, "MAX_TOTAL_CHARS", 50)

    def fake_gh_get(path: str, *, raw: bool = False) -> _FakeResp:
        if path == "/repos/o/r":
            return _FakeResp(json_data={"default_branch": "main"})
        if path.startswith("/repos/o/r/git/trees/"):
            return _FakeResp(json_data=_tree("main.py", "app.py"))
        return _FakeResp(text="Z" * 100)

    monkeypatch.setattr(sources, "_gh_get", fake_gh_get)
    digest = fetch_github_code_context("https://github.com/o/r")
    assert "truncated — code budget reached" in digest


def _tree_sha(sha: str, *paths: str) -> dict:
    t = _tree(*paths)
    t["sha"] = sha
    return t


def test_fetch_github_code_context_caches_by_tree_sha(
    monkeypatch: pytest.MonkeyPatch, tmp_path: object
) -> None:
    # Target the real submodule (venery/__init__ shadows it with the singleton).
    monkeypatch.setattr(sys.modules["venery.store"], "store", Store(tmp_path / "z.db"))
    contents = {"n": 0}

    def fake_gh_get(path: str, *, raw: bool = False) -> _FakeResp:
        if path == "/repos/o/r":
            return _FakeResp(
                json_data={"default_branch": "main", "description": "d", "language": "Python"}
            )
        if path.startswith("/repos/o/r/git/trees/"):
            return _FakeResp(json_data=_tree_sha("treesha-abc", "main.py", "src/auth/login.py"))
        if path.startswith("/repos/o/r/contents/"):
            contents["n"] += 1
            return _FakeResp(text=f"BODY::{path}")
        raise AssertionError(path)

    monkeypatch.setattr(sources, "_gh_get", fake_gh_get)

    first = fetch_github_code_context("https://github.com/o/r")
    cold = contents["n"]
    assert cold > 0  # cold run fetched file contents

    second = fetch_github_code_context("https://github.com/o/r")
    assert second == first  # byte-identical, served from the cache
    assert contents["n"] == cold  # warm run made NO new content fetches


def test_fetch_github_code_context_cache_disabled_by_flag(
    monkeypatch: pytest.MonkeyPatch, tmp_path: object
) -> None:
    monkeypatch.setattr(sys.modules["venery.store"], "store", Store(tmp_path / "z.db"))
    monkeypatch.setenv("PENTHOUND_LYMER_CODE_CACHE", "off")
    contents = {"n": 0}

    def fake_gh_get(path: str, *, raw: bool = False) -> _FakeResp:
        if path == "/repos/o/r":
            return _FakeResp(json_data={"default_branch": "main"})
        if path.startswith("/repos/o/r/git/trees/"):
            return _FakeResp(json_data=_tree_sha("treesha-xyz", "main.py"))
        if path.startswith("/repos/o/r/contents/"):
            contents["n"] += 1
            return _FakeResp(text="BODY")
        raise AssertionError(path)

    monkeypatch.setattr(sources, "_gh_get", fake_gh_get)
    fetch_github_code_context("https://github.com/o/r")
    n = contents["n"]
    fetch_github_code_context("https://github.com/o/r")
    assert contents["n"] == 2 * n  # cache off → re-fetched every time


# --------------------------------------------------------------------------- #
# Phase 3: segment-based skip, infra detection, quota-aware selection
# --------------------------------------------------------------------------- #
def test_skip_is_segment_based_not_substring() -> None:
    # The old bare "test" substring wrongly dropped these; segment matching must not.
    assert _is_skipped("app/latest_data.py") is False
    assert _is_skipped("contestants/list.py") is False
    # Real skips are whole path segments.
    assert _is_skipped("src/tests/foo.py") is True
    assert _is_skipped("test/foo.py") is True
    assert _is_skipped("node_modules/x/y.js") is True
    assert _is_skipped("a/__tests__/b.ts") is True


def test_skip_test_filenames_by_convention() -> None:
    assert _is_skipped("src/foo.test.ts") is True
    assert _is_skipped("src/test_foo.py") is True
    assert _is_skipped("src/foo_test.go") is True
    assert _is_skipped("src/foo.spec.js") is True
    assert _is_skipped("src/foo.py") is False


def test_is_infra_detects_iac_and_ci() -> None:
    assert _is_infra(".github/workflows/deploy.yml") is True
    assert _is_infra("infra/main.tf") is True
    assert _is_infra("serverless.yml") is True
    assert _is_infra("k8s/deployment.yaml") is True
    assert _is_infra("helm/chart.yaml") is True
    assert _is_infra("src/app.py") is False


def test_github_workflows_survives_skip_and_is_interesting() -> None:
    # ".github" is distinct from the skipped ".git" segment, so CI files survive.
    assert _is_skipped(".github/workflows/deploy.yml") is False
    assert _is_interesting(".github/workflows/deploy.yml") is True


def test_select_reserves_infra_quota_against_the_cap() -> None:
    # 60 interesting app files would fill the cap; two IaC/CI files at the END of
    # the tree must still be selected thanks to the reserved infra quota.
    app = [f"src/routes/route{i}.py" for i in range(60)]
    infra = [".github/workflows/ci.yml", "infra/main.tf"]
    selected = _select_files(app + infra)
    assert len(selected) == MAX_FILES
    assert ".github/workflows/ci.yml" in selected
    assert "infra/main.tf" in selected


def test_select_keeps_everything_when_under_cap() -> None:
    # Infra-heavy repo UNDER the cap: the infra quota is a floor, not a ceiling —
    # every interesting file is kept (no clamping, no free slots wasted).
    infra = [f"infra/mod{i}/main.tf" for i in range(25)]
    app = [f"src/route{i}.py" for i in range(5)]
    selected = _select_files(infra + app)
    assert len(selected) == 30
    assert all(p in selected for p in infra)


def test_is_infra_avoids_substring_false_positives() -> None:
    assert _is_infra("src/helmet/config.js") is False
    assert _is_infra("k8siren.py") is False
    assert _is_infra("notes/myterraformhelper.py") is False
    assert _is_infra("state/x.tfstate.backup") is False
    assert _is_infra(".tfignore") is False
    # Real infra is still detected.
    assert _is_infra("infra/main.tf") is True
    assert _is_infra("deploy/helm/values.yaml") is True
