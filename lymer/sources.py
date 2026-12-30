"""Input ingestion for Lymer.

Turns several source types into the plain-text "source document" the STRIDE
engine consumes:

* a PRD uploaded as a PDF (bytes),
* a PRD fetched from a GitHub file or a Confluence page,
* a GitHub repository, summarized into a code-context digest.

Network/parse work is synchronous (requests + pypdf); callers run it off the
event loop via ``asyncio.to_thread``.
"""

from __future__ import annotations

import hashlib
import html
import io
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import requests
from pypdf import PdfReader

from penthound.config import Config


logger = logging.getLogger(__name__)


GITHUB_API = "https://api.github.com"
HTTP_TIMEOUT = 30

# Infra / CI / dependency manifests — where the REAL architecture, trust
# boundaries, and supply chain live. Reserved a quota so they survive the file cap.
INFRA_PATTERNS = (
    ".github/workflows",
    ".gitlab-ci",
    "serverless.",
    "cloudformation",
    ".cfn.",
    ".bicep",
    "terraform",
    ".tf",
    ".tfvars",
    "k8s",
    "kubernetes",
    "helm",
    "chart.yaml",
    "values.yaml",
    "dockerfile",
    "docker-compose",
    "compose.y",
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
)
# Application-level files worth reading: entrypoints, auth, configs, routing.
APP_PATTERNS = (
    "readme",
    "openapi",
    "swagger",
    "ingress",
    "route",
    "router",
    "auth",
    "login",
    "session",
    "permission",
    "middleware",
    "security",
    "config",
    "settings",
    "schema",
    "models",
    "main.",
    "app.",
    "server.",
    "index.",
)
INTERESTING_PATTERNS = INFRA_PATTERNS + APP_PATTERNS

# Directory components to skip entirely. Matched as whole path SEGMENTS (not
# substrings), so "latest_data.py" / "contestants/" are no longer collateral
# damage of a bare "test" substring.
SKIP_SEGMENTS = frozenset(
    {
        "node_modules",
        "vendor",
        "dist",
        "build",
        ".git",
        ".terraform",  # provider/module cache, not source
        "__pycache__",
        ".venv",
        "venv",
        "test",
        "tests",
        "__tests__",
        "testdata",
        "e2e",
        "coverage",
    }
)
# Infra detected precisely (not by loose substring): file extensions, whole path
# segments, and a few specific filenames. Avoids "helmet"~"helm", "x.tfstate"~".tf".
INFRA_EXTENSIONS = (".tf", ".tfvars", ".bicep")
INFRA_SEGMENTS = frozenset({"terraform", "k8s", "kubernetes", "helm", ".github"})
INFRA_FILE_SUBSTRINGS = (
    ".github/workflows",
    ".gitlab-ci",
    "serverless.",
    "cloudformation",
    ".cfn.",
    "chart.yaml",
    "values.yaml",
    "dockerfile",
    "docker-compose",
    "compose.y",
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
)
# Test FILES, by conventional naming.
_TEST_FILE_RE = re.compile(r"(^test_|_test\.|\.test\.|\.spec\.)", re.IGNORECASE)

MAX_FILES = 40
MAX_INFRA = 20  # reserved slots so IaC/CI survive the MAX_FILES cap
MAX_FILE_CHARS = 8_000
MAX_TOTAL_CHARS = 80_000

# Bump when the digest assembly / _select_files LOGIC changes shape, so a cached
# digest from an older layout is never served. The budget constants above are
# folded into the cache key automatically, so only logic changes need a manual bump.
_CODE_CONTEXT_CACHE_VERSION = 1


class SourceError(Exception):
    """Raised when a source cannot be fetched or parsed."""


# --------------------------------------------------------------------------- #
# PDF
# --------------------------------------------------------------------------- #
def extract_pdf_text(data: bytes) -> str:
    """Extract text from a PDF byte stream."""
    try:
        reader = PdfReader(io.BytesIO(data))
        pages = [page.extract_text() or "" for page in reader.pages]
    except Exception as e:
        raise SourceError(f"Could not read PDF: {e}") from e

    text = "\n\n".join(p.strip() for p in pages if p.strip())
    if not text.strip():
        raise SourceError("No extractable text found in PDF (it may be scanned images)")
    return text


# --------------------------------------------------------------------------- #
# GitHub
# --------------------------------------------------------------------------- #
def _github_headers() -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    pat = Config.get("penthound_git_pat")
    if pat:
        headers["Authorization"] = f"token {pat}"
    return headers


def _parse_github_repo(url: str) -> tuple[str, str]:
    """Return (owner, repo) from a GitHub URL or 'owner/repo' string."""
    url = url.strip()
    if url.startswith(("http://", "https://")):
        parts = urlparse(url).path.strip("/").split("/")
    else:
        parts = url.split("/")
    parts = [p for p in parts if p]
    if len(parts) < 2:
        raise SourceError(f"Not a valid GitHub repository: {url}")
    owner, repo = parts[0], parts[1]
    return owner, repo.removesuffix(".git")


def _gh_get(path: str, *, raw: bool = False) -> requests.Response:
    headers = _github_headers()
    if raw:
        headers["Accept"] = "application/vnd.github.raw"
    resp = requests.get(f"{GITHUB_API}{path}", headers=headers, timeout=HTTP_TIMEOUT)
    if resp.status_code == 404:
        raise SourceError(f"GitHub resource not found: {path} (private repo without a token?)")
    if resp.status_code == 403 and "rate limit" in resp.text.lower():
        raise SourceError("GitHub API rate limit hit — add a Git token in Settings")
    if not resp.ok:
        raise SourceError(f"GitHub API error {resp.status_code}: {resp.text[:200]}")
    return resp


def _is_skipped(path: str) -> bool:
    """Skip vendored/build/test paths by whole path SEGMENT (and test filenames),
    so a substring like 'test' in 'latest_data.py' is no longer collateral damage."""
    segments = path.lower().split("/")
    if any(seg in SKIP_SEGMENTS for seg in segments):
        return True
    return bool(_TEST_FILE_RE.search(segments[-1]))


def _is_infra(path: str) -> bool:
    """Precise infra/CI/manifest detection (by extension, path segment, or specific
    filename) — not loose substring, so 'helmet/' or 'x.tfstate' aren't false infra."""
    low = path.lower()
    segments = low.split("/")
    name = segments[-1]
    if name.endswith(INFRA_EXTENSIONS):
        return True
    if any(seg in INFRA_SEGMENTS for seg in segments):
        return True
    return any(sub in low for sub in INFRA_FILE_SUBSTRINGS)


def _is_interesting(path: str) -> bool:
    if _is_skipped(path):
        return False
    low = path.lower()
    return any(pat in low for pat in INTERESTING_PATTERNS)


def _select_files(paths: list[str]) -> list[str]:
    """Choose which files to read. When everything fits under MAX_FILES, take it
    all in tree order. Only when interesting files exceed the cap do we partition:
    reserve infra/CI as a FLOOR (at least MAX_INFRA, more when app files are few)
    so architecture-critical IaC isn't crowded out, then fill with app files."""
    interesting = [p for p in paths if _is_interesting(p)]
    if len(interesting) <= MAX_FILES:
        return interesting
    infra = [p for p in interesting if _is_infra(p)]
    app = [p for p in interesting if not _is_infra(p)]
    keep_infra = infra[: max(MAX_INFRA, MAX_FILES - len(app))]
    return (keep_infra + app)[:MAX_FILES]


def _code_cache_enabled() -> bool:
    return (Config.get("penthound_lymer_code_cache") or "true").strip().lower() not in {
        "0",
        "false",
        "no",
        "off",
    }


def _code_context_cache_key(
    owner: str, repo: str, tree_sha: str, description: str, language: str
) -> str:
    """Content-addressed key: a hit is byte-identical to a fresh fetch. The tree SHA
    changes iff any file's content changes; description/language and the selection/
    budget constants are folded in so a change in any of them misses cleanly."""
    raw = "\x00".join(
        [
            owner,
            repo,
            tree_sha,
            description,
            language,
            str(MAX_FILES),
            str(MAX_INFRA),
            str(MAX_FILE_CHARS),
            str(MAX_TOTAL_CHARS),
            f"v{_CODE_CONTEXT_CACHE_VERSION}",
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _code_context_cache_get(key: str) -> str | None:
    """Read-through cache lookup. Best-effort: a cache failure must never break a
    fetch, so any error degrades to a cache miss."""
    try:
        # Lazy: avoids an import cycle at load and lets tests inject a temp store
        # via sys.modules["venery.store"].store.
        from venery.store import store  # noqa: PLC0415

        return store.get_code_context(key)
    except Exception:  # noqa: BLE001 - cache is best-effort; fall back to a live fetch
        logger.debug("code-context cache read failed", exc_info=True)
        return None


def _code_context_cache_put(key: str, owner: str, repo: str, tree_sha: str, digest: str) -> None:
    try:
        from venery.store import store  # noqa: PLC0415 - lazy (see cache_get)

        store.put_code_context(key, digest, owner=owner, repo=repo, tree_sha=tree_sha)
    except Exception:  # noqa: BLE001 - cache write is best-effort; the digest is already built
        logger.debug("code-context cache write failed", exc_info=True)


def fetch_github_code_context(repo_url: str, ref: str | None = None) -> str:
    """Summarize a GitHub repo into a code-context digest for threat modeling."""
    owner, repo = _parse_github_repo(repo_url)

    meta = _gh_get(f"/repos/{owner}/{repo}").json()
    branch = ref or meta.get("default_branch") or "main"
    description = meta.get("description") or ""
    language = meta.get("language") or "unknown"

    tree = _gh_get(f"/repos/{owner}/{repo}/git/trees/{branch}?recursive=1").json()

    # Content-addressed read-through cache. The tree SHA changes iff any file's
    # content changes, so an identical tree + identical selection/budget config
    # yields a byte-identical digest — a hit skips the per-file content fetches
    # (the bulk of the round-trips + rate-limit pressure). Engages only with a real
    # tree SHA; a hit is indistinguishable from a fresh rebuild.
    cache_key = ""
    tree_sha = tree.get("sha") or ""
    if tree_sha and _code_cache_enabled():
        cache_key = _code_context_cache_key(owner, repo, tree_sha, description, language)
        cached = _code_context_cache_get(cache_key)
        if cached is not None:
            return cached

    if tree.get("truncated"):
        # Very large repo — we still proceed with whatever the tree returned.
        pass
    files = [n for n in tree.get("tree", []) if n.get("type") == "blob"]
    paths = [f["path"] for f in files]

    selected = _select_files(paths)

    lines = [
        f"# Repository: {owner}/{repo}",
        f"Primary language: {language}",
        f"Description: {description}" if description else "",
        "",
        f"## File tree ({len(paths)} files, showing structure)",
    ]
    lines.extend(f"- {p}" for p in paths[:300])
    lines.append("")
    lines.append("## Key file contents")

    # Fetch the selected files concurrently. They're independent network
    # round-trips, so serializing them (up to MAX_FILES x HTTP latency)
    # dominated runtime; a small pool collapses that to roughly one round-trip.
    def _fetch(path: str) -> tuple[str, str] | None:
        try:
            return path, _gh_get(
                f"/repos/{owner}/{repo}/contents/{path}?ref={branch}", raw=True
            ).text
        except SourceError:
            return None

    contents: dict[str, str] = {}
    if selected:
        with ThreadPoolExecutor(max_workers=min(8, len(selected))) as pool:
            for fetched in pool.map(_fetch, selected):
                if fetched is not None:
                    contents[fetched[0]] = fetched[1]

    # Apply the char budget in the original (deterministic) selection order.
    total = 0
    for path in selected:
        content = contents.get(path)
        if content is None:
            continue
        snippet = content[:MAX_FILE_CHARS]
        if total + len(snippet) > MAX_TOTAL_CHARS:
            lines.append(f"\n*(truncated — code budget reached at {path})*")
            break
        total += len(snippet)
        lines.append(f"\n### {path}\n```\n{snippet}\n```")

    digest = "\n".join(line for line in lines if line is not None)
    # Cache only a COMPLETE fetch. A transient per-file failure (5xx) silently omits
    # that file; caching that degraded digest would pin the gap to this commit until
    # it changes. On a partial fetch, skip caching so a later run can recover.
    if cache_key and len(contents) == len(selected):
        _code_context_cache_put(cache_key, owner, repo, tree_sha, digest)
    return digest


def fetch_github_file(url: str) -> tuple[str, bytes | None]:
    """Fetch a single GitHub file (e.g. a PRD).

    Returns (text, pdf_bytes). For PDFs, text is empty and pdf_bytes is set so
    the caller can run :func:`extract_pdf_text`.
    """
    owner, repo = _parse_github_repo(url)
    parts = urlparse(url).path.strip("/").split("/")
    # .../owner/repo/blob/<ref>/<path...>
    if "blob" in parts:
        idx = parts.index("blob")
        ref = parts[idx + 1]
        path = "/".join(parts[idx + 2 :])
    else:
        raise SourceError("Provide a GitHub file URL like .../blob/<branch>/<path>")
    if not path:
        raise SourceError("GitHub file URL has no file path")

    resp = _gh_get(f"/repos/{owner}/{repo}/contents/{path}?ref={ref}", raw=True)
    if path.lower().endswith(".pdf"):
        return "", resp.content
    return resp.text, None


# --------------------------------------------------------------------------- #
# Confluence
# --------------------------------------------------------------------------- #
def _strip_html(markup: str) -> str:
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", markup, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<br\s*/?>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"</(p|div|li|h[1-6]|tr)>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _confluence_page_id(url: str) -> str | None:
    m = re.search(r"/pages/(\d+)", url)
    return m.group(1) if m else None


def fetch_confluence_page(url: str) -> str:
    """Fetch a Confluence Cloud page body as plain text.

    Requires PENTHOUND_CONFLUENCE_BASE_URL, PENTHOUND_CONFLUENCE_EMAIL, and
    PENTHOUND_CONFLUENCE_API_TOKEN to be configured.
    """
    base = Config.get("penthound_confluence_base_url")
    email = Config.get("penthound_confluence_email")
    token = Config.get("penthound_confluence_api_token")
    if not (base and email and token):
        raise SourceError(
            "Confluence is not configured — set PENTHOUND_CONFLUENCE_BASE_URL, "
            "PENTHOUND_CONFLUENCE_EMAIL, and PENTHOUND_CONFLUENCE_API_TOKEN"
        )

    page_id = _confluence_page_id(url)
    if not page_id:
        raise SourceError("Could not find a page id in the Confluence URL (expected /pages/<id>)")

    api = f"{base.rstrip('/')}/wiki/rest/api/content/{page_id}?expand=body.storage,title"
    resp = requests.get(api, auth=(email, token), timeout=HTTP_TIMEOUT)
    if resp.status_code in (401, 403):
        raise SourceError("Confluence auth failed — check email and API token")
    if resp.status_code == 404:
        raise SourceError(f"Confluence page {page_id} not found")
    if not resp.ok:
        raise SourceError(f"Confluence API error {resp.status_code}: {resp.text[:200]}")

    data = resp.json()
    title = data.get("title", "")
    body = data.get("body", {}).get("storage", {}).get("value", "")
    text = _strip_html(body)
    if not text:
        raise SourceError("Confluence page has no readable body")
    return f"# {title}\n\n{text}" if title else text
