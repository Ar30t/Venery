import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

import docker
from docker.errors import DockerException, ImageNotFound


# Name generation utilities


def _slugify_for_run_name(text: str, max_length: int = 32) -> str:
    text = text.lower().strip()
    text = re.sub(r"[^a-z0-9]+", "-", text)
    text = text.strip("-")
    if len(text) > max_length:
        text = text[:max_length].rstrip("-")
    return text or "pentest"


def _derive_target_label_for_run_name(targets_info: list[dict[str, Any]] | None) -> str:  # noqa: PLR0911
    if not targets_info:
        return "pentest"

    first = targets_info[0]
    target_type = first.get("type")
    details = first.get("details", {}) or {}
    original = first.get("original", "") or ""

    if target_type == "web_application":
        url = details.get("target_url", original)
        try:
            parsed = urlparse(url)
            return str(parsed.netloc or parsed.path or url)
        except Exception:  # noqa: BLE001
            return str(url)

    if target_type == "repository":
        repo = details.get("target_repo", original)
        parsed = urlparse(repo)
        path = parsed.path or repo
        name = path.rstrip("/").split("/")[-1] or path
        if name.endswith(".git"):
            name = name[:-4]
        return str(name)

    if target_type == "local_code":
        path_str = details.get("target_path", original)
        try:
            return str(Path(path_str).name or path_str)
        except Exception:  # noqa: BLE001
            return str(path_str)

    if target_type == "ip_address":
        return str(details.get("target_ip", original) or original)

    return str(original or "pentest")


def generate_run_name(targets_info: list[dict[str, Any]] | None = None) -> str:
    base_label = _derive_target_label_for_run_name(targets_info)
    slug = _slugify_for_run_name(base_label)

    random_suffix = secrets.token_hex(2)

    return f"{slug}_{random_suffix}"


# Target processing utilities

_SUPPORTED_SCOPE_MODES = {"auto", "diff", "full"}
_MAX_FILES_PER_SECTION = 120
_MAX_PATCH_FILES = 8
_MAX_PATCH_CHARS_PER_FILE = 2500


@dataclass
class DiffEntry:
    status: str
    path: str
    old_path: str | None = None
    similarity: int | None = None


@dataclass
class RepoDiffScope:
    source_path: str
    workspace_subdir: str | None
    base_ref: str
    merge_base: str
    added_files: list[str]
    modified_files: list[str]
    renamed_files: list[dict[str, Any]]
    deleted_files: list[str]
    analyzable_files: list[str]
    truncated_sections: dict[str, bool] = field(default_factory=dict)
    patch_snippets: dict[str, str] = field(default_factory=dict)

    def to_metadata(self) -> dict[str, Any]:
        return {
            "source_path": self.source_path,
            "workspace_subdir": self.workspace_subdir,
            "base_ref": self.base_ref,
            "merge_base": self.merge_base,
            "added_files": self.added_files,
            "modified_files": self.modified_files,
            "renamed_files": self.renamed_files,
            "deleted_files": self.deleted_files,
            "analyzable_files": self.analyzable_files,
            "added_files_count": len(self.added_files),
            "modified_files_count": len(self.modified_files),
            "renamed_files_count": len(self.renamed_files),
            "deleted_files_count": len(self.deleted_files),
            "analyzable_files_count": len(self.analyzable_files),
            "truncated_sections": self.truncated_sections,
            "patch_files_included": len(self.patch_snippets),
        }


@dataclass
class DiffScopeResult:
    active: bool
    mode: str
    instruction_block: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


def _run_git_command(
    repo_path: Path, args: list[str], check: bool = True
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["git", "-C", str(repo_path), *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=check,
    )


def _run_git_command_raw(
    repo_path: Path, args: list[str], check: bool = True
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603
        ["git", "-C", str(repo_path), *args],  # noqa: S607
        capture_output=True,
        check=check,
    )


def _is_ci_environment(env: dict[str, str]) -> bool:
    return any(
        env.get(key)
        for key in (
            "CI",
            "GITHUB_ACTIONS",
            "GITLAB_CI",
            "JENKINS_URL",
            "BUILDKITE",
            "CIRCLECI",
        )
    )


def _is_pr_environment(env: dict[str, str]) -> bool:
    return any(
        env.get(key)
        for key in (
            "GITHUB_BASE_REF",
            "GITHUB_HEAD_REF",
            "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
            "GITLAB_MERGE_REQUEST_TARGET_BRANCH_NAME",
            "SYSTEM_PULLREQUEST_TARGETBRANCH",
        )
    )


def _is_git_repo(repo_path: Path) -> bool:
    result = _run_git_command(repo_path, ["rev-parse", "--is-inside-work-tree"], check=False)
    return result.returncode == 0 and result.stdout.strip().lower() == "true"


def _is_repo_shallow(repo_path: Path) -> bool:
    result = _run_git_command(repo_path, ["rev-parse", "--is-shallow-repository"], check=False)
    if result.returncode == 0:
        value = result.stdout.strip().lower()
        if value in {"true", "false"}:
            return value == "true"

    git_meta = repo_path / ".git"
    if git_meta.is_dir():
        return (git_meta / "shallow").exists()
    if git_meta.is_file():
        try:
            content = git_meta.read_text(encoding="utf-8").strip()
        except OSError:
            return False
        if content.startswith("gitdir:"):
            git_dir = content.split(":", 1)[1].strip()
            resolved = (repo_path / git_dir).resolve()
            return (resolved / "shallow").exists()
    return False


def _git_ref_exists(repo_path: Path, ref: str) -> bool:
    result = _run_git_command(repo_path, ["rev-parse", "--verify", "--quiet", ref], check=False)
    return result.returncode == 0


def _resolve_origin_head_ref(repo_path: Path) -> str | None:
    result = _run_git_command(
        repo_path, ["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"], check=False
    )
    if result.returncode != 0:
        return None
    ref = result.stdout.strip()
    return ref or None


def _extract_branch_name(ref: str | None) -> str | None:
    if not ref:
        return None
    value = ref.strip()
    if not value:
        return None
    return value.split("/")[-1]


def _extract_github_base_sha(env: dict[str, str]) -> str | None:
    event_path = env.get("GITHUB_EVENT_PATH", "").strip()
    if not event_path:
        return None

    path = Path(event_path)
    if not path.exists():
        return None

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None

    base_sha = payload.get("pull_request", {}).get("base", {}).get("sha")
    if isinstance(base_sha, str) and base_sha.strip():
        return base_sha.strip()
    return None


def _resolve_default_branch_name(repo_path: Path, env: dict[str, str]) -> str | None:
    github_base_ref = env.get("GITHUB_BASE_REF", "").strip()
    if github_base_ref:
        return github_base_ref

    origin_head = _resolve_origin_head_ref(repo_path)
    if origin_head:
        branch = _extract_branch_name(origin_head)
        if branch:
            return branch

    if _git_ref_exists(repo_path, "refs/remotes/origin/main"):
        return "main"
    if _git_ref_exists(repo_path, "refs/remotes/origin/master"):
        return "master"

    return None


# Every path component must start with a non-dash: the "origin/" prefix is stripped
# before the name reaches git, so "origin/--upload-pack=x" is as dangerous as
# "--upload-pack=x" (and `git check-ref-format` accepts it).
_BASE_REF_COMPONENT = r"[\w.@+#][\w.@+#=%,~^-]*"
_BASE_REF_RE = re.compile(rf"{_BASE_REF_COMPONENT}(?:/{_BASE_REF_COMPONENT})*")


def validate_base_ref(ref: str | None) -> str | None:
    """Return ``ref`` unchanged, or raise ValueError if git could misread it."""
    value = (ref or "").strip()
    if value and (".." in value or not _BASE_REF_RE.fullmatch(value)):
        raise ValueError(f"Invalid base ref: {value!r}")
    return ref


def _normalize_user_base_ref(ref: str) -> str:
    validate_base_ref(ref)
    value = ref.strip()
    if not value:
        return value
    if value.startswith("refs/"):
        return value
    if value.startswith("origin/"):
        return f"refs/remotes/{value}"
    if "/" not in value:
        return f"refs/remotes/origin/{value}"
    return value


def _branch_name_from_base_ref(base_ref: str) -> str | None:
    if base_ref.startswith("refs/remotes/origin/"):
        return base_ref.removeprefix("refs/remotes/origin/")
    if base_ref.startswith("origin/"):
        return base_ref.removeprefix("origin/")
    if "/" not in base_ref and not base_ref.startswith("refs/"):
        return base_ref
    return None


def prepare_repo_for_diff_scope(repo_path: Path, diff_base: str | None) -> None:
    """Fetch remote refs so merge-base against the base branch can succeed."""
    branches: list[str] = []
    if diff_base and diff_base.strip():
        normalized = _normalize_user_base_ref(diff_base)
        branch = _branch_name_from_base_ref(normalized)
        if branch:
            branches.append(branch)
    else:
        branches.extend(["main", "master"])

    seen: set[str] = set()
    for branch in branches:
        if branch in seen:
            continue
        seen.add(branch)
        remote_ref = f"refs/remotes/origin/{branch}"
        if _git_ref_exists(repo_path, remote_ref):
            continue
        # A full refspec can't be parsed as an option, whatever the branch is called.
        _run_git_command(
            repo_path, ["fetch", "origin", f"+refs/heads/{branch}:{remote_ref}"], check=False
        )


def _resolve_base_ref(repo_path: Path, diff_base: str | None, env: dict[str, str]) -> str:
    if diff_base and diff_base.strip():
        normalized = _normalize_user_base_ref(diff_base)
        if _git_ref_exists(repo_path, normalized):
            return normalized
        branch = _branch_name_from_base_ref(normalized)
        if branch:
            candidate = f"refs/remotes/origin/{branch}"
            if _git_ref_exists(repo_path, candidate):
                return candidate
        return normalized

    github_base_ref = env.get("GITHUB_BASE_REF", "").strip()
    if github_base_ref:
        github_candidate = f"refs/remotes/origin/{github_base_ref}"
        if _git_ref_exists(repo_path, github_candidate):
            return github_candidate

    github_base_sha = _extract_github_base_sha(env)
    if github_base_sha and _git_ref_exists(repo_path, github_base_sha):
        return github_base_sha

    origin_head = _resolve_origin_head_ref(repo_path)
    if origin_head and _git_ref_exists(repo_path, origin_head):
        return origin_head

    if _git_ref_exists(repo_path, "refs/remotes/origin/main"):
        return "refs/remotes/origin/main"

    if _git_ref_exists(repo_path, "refs/remotes/origin/master"):
        return "refs/remotes/origin/master"

    raise ValueError(
        "Unable to resolve a base ref for diff-scope. Pass --diff-base explicitly "
        "(for example: --diff-base origin/main)."
    )


def _get_current_branch_name(repo_path: Path) -> str | None:
    result = _run_git_command(repo_path, ["rev-parse", "--abbrev-ref", "HEAD"], check=False)
    if result.returncode != 0:
        return None
    branch_name = result.stdout.strip()
    if not branch_name or branch_name == "HEAD":
        return None
    return branch_name


def _parse_name_status_z(raw_output: bytes) -> list[DiffEntry]:
    if not raw_output:
        return []

    tokens = [
        token.decode("utf-8", errors="replace") for token in raw_output.split(b"\x00") if token
    ]
    entries: list[DiffEntry] = []
    index = 0

    while index < len(tokens):
        token = tokens[index]
        status_raw = token
        status_code = status_raw[:1]
        similarity: int | None = None
        if len(status_raw) > 1 and status_raw[1:].isdigit():
            similarity = int(status_raw[1:])

        # Git's -z output for --name-status is:
        # - non-rename/copy: <status>\0<path>\0
        # - rename/copy: <statusN>\0<old_path>\0<new_path>\0
        if status_code in {"R", "C"} and index + 2 < len(tokens):
            old_path = tokens[index + 1]
            new_path = tokens[index + 2]
            entries.append(
                DiffEntry(
                    status=status_code,
                    path=new_path,
                    old_path=old_path,
                    similarity=similarity,
                )
            )
            index += 3
            continue

        if index + 1 < len(tokens):
            path = tokens[index + 1]
            entries.append(DiffEntry(status=status_code, path=path, similarity=similarity))
            index += 2
            continue

        # Backward-compat fallback if output is tab-delimited unexpectedly.
        status_fallback, has_tab, first_path = token.partition("\t")
        if not has_tab:
            break
        fallback_code = status_fallback[:1]
        fallback_similarity: int | None = None
        if len(status_fallback) > 1 and status_fallback[1:].isdigit():
            fallback_similarity = int(status_fallback[1:])
        entries.append(
            DiffEntry(status=fallback_code, path=first_path, similarity=fallback_similarity)
        )
        index += 1

    return entries


def _append_unique(container: list[str], seen: set[str], path: str) -> None:
    if path and path not in seen:
        seen.add(path)
        container.append(path)


def _classify_diff_entries(entries: list[DiffEntry]) -> dict[str, Any]:
    added_files: list[str] = []
    modified_files: list[str] = []
    deleted_files: list[str] = []
    renamed_files: list[dict[str, Any]] = []
    analyzable_files: list[str] = []
    analyzable_seen: set[str] = set()
    modified_seen: set[str] = set()

    for entry in entries:
        path = entry.path
        if not path:
            continue

        if entry.status == "D":
            deleted_files.append(path)
            continue

        if entry.status == "A":
            added_files.append(path)
            _append_unique(analyzable_files, analyzable_seen, path)
            continue

        if entry.status == "M":
            _append_unique(modified_files, modified_seen, path)
            _append_unique(analyzable_files, analyzable_seen, path)
            continue

        if entry.status == "R":
            renamed_files.append(
                {
                    "old_path": entry.old_path,
                    "new_path": path,
                    "similarity": entry.similarity,
                }
            )
            _append_unique(analyzable_files, analyzable_seen, path)
            if entry.similarity is None or entry.similarity < 100:
                _append_unique(modified_files, modified_seen, path)
            continue

        if entry.status == "C":
            _append_unique(modified_files, modified_seen, path)
            _append_unique(analyzable_files, analyzable_seen, path)
            continue

        _append_unique(modified_files, modified_seen, path)
        _append_unique(analyzable_files, analyzable_seen, path)

    return {
        "added_files": added_files,
        "modified_files": modified_files,
        "deleted_files": deleted_files,
        "renamed_files": renamed_files,
        "analyzable_files": analyzable_files,
    }


def _collect_patch_snippets(
    repo_path: Path,
    merge_base: str,
    files: list[str],
    *,
    max_files: int = _MAX_PATCH_FILES,
    max_chars_per_file: int = _MAX_PATCH_CHARS_PER_FILE,
) -> dict[str, str]:
    snippets: dict[str, str] = {}
    for path in files[:max_files]:
        result = _run_git_command_raw(
            repo_path,
            ["diff", merge_base, "HEAD", "--", path],
            check=False,
        )
        if result.returncode != 0:
            continue
        text = result.stdout.decode("utf-8", errors="replace").strip()
        if not text:
            continue
        snippets[path] = text[:max_chars_per_file]
    return snippets


def _truncate_file_list(
    files: list[str], max_files: int = _MAX_FILES_PER_SECTION
) -> tuple[list[str], bool]:
    if len(files) <= max_files:
        return files, False
    return files[:max_files], True


def build_diff_scope_instruction(scopes: list[RepoDiffScope]) -> str:  # noqa: PLR0912
    lines = [
        "The user is requesting a review of a Pull Request.",
        "Instruction: Direct your analysis primarily at the changes in the listed files. "
        "You may reference other files in the repository for context (imports, definitions, "
        "usage), but report findings only if they relate to the listed changes.",
        "For Added files, review the entire file content.",
        "For Modified files, focus primarily on the changed areas.",
    ]

    for scope in scopes:
        repo_name = scope.workspace_subdir or Path(scope.source_path).name or "repository"
        lines.append("")
        lines.append(f"Repository Scope: {repo_name}")
        lines.append(f"Base reference: {scope.base_ref}")
        lines.append(f"Merge base: {scope.merge_base}")

        focus_files, focus_truncated = _truncate_file_list(scope.analyzable_files)
        scope.truncated_sections["analyzable_files"] = focus_truncated
        if focus_files:
            lines.append("Primary Focus (changed files to analyze):")
            lines.extend(f"- {path}" for path in focus_files)
            if focus_truncated:
                lines.append(f"- ... ({len(scope.analyzable_files) - len(focus_files)} more files)")
        else:
            lines.append("Primary Focus: No analyzable changed files detected.")

        added_files, added_truncated = _truncate_file_list(scope.added_files)
        scope.truncated_sections["added_files"] = added_truncated
        if added_files:
            lines.append("Added files (review entire file):")
            lines.extend(f"- {path}" for path in added_files)
            if added_truncated:
                lines.append(f"- ... ({len(scope.added_files) - len(added_files)} more files)")

        modified_files, modified_truncated = _truncate_file_list(scope.modified_files)
        scope.truncated_sections["modified_files"] = modified_truncated
        if modified_files:
            lines.append("Modified files (focus on changes):")
            lines.extend(f"- {path}" for path in modified_files)
            if modified_truncated:
                lines.append(
                    f"- ... ({len(scope.modified_files) - len(modified_files)} more files)"
                )

        if scope.renamed_files:
            rename_lines = []
            for rename in scope.renamed_files:
                old_path = rename.get("old_path") or "unknown"
                new_path = rename.get("new_path") or "unknown"
                similarity = rename.get("similarity")
                if isinstance(similarity, int):
                    rename_lines.append(f"- {old_path} -> {new_path} (similarity {similarity}%)")
                else:
                    rename_lines.append(f"- {old_path} -> {new_path}")
            lines.append("Renamed files:")
            lines.extend(rename_lines)

        deleted_files, deleted_truncated = _truncate_file_list(scope.deleted_files)
        scope.truncated_sections["deleted_files"] = deleted_truncated
        if deleted_files:
            lines.append("Note: These files were deleted (context only, not analyzable):")
            lines.extend(f"- {path}" for path in deleted_files)
            if deleted_truncated:
                lines.append(f"- ... ({len(scope.deleted_files) - len(deleted_files)} more files)")

        if scope.patch_snippets:
            lines.append("Unified diff excerpts (truncated):")
            for path, patch in scope.patch_snippets.items():
                lines.append(f"--- {path} ---")
                lines.append(patch)

    return "\n".join(lines).strip()


def preview_diff_scope_for_repo(
    repo_url: str,
    *,
    branch: str | None = None,
    diff_base: str | None = None,
) -> dict[str, Any]:
    """Clone a repo and return diff-scope metadata without starting a scan."""
    # Random suffix: a same-second preview would otherwise wipe this one's clone.
    run_name = f"preview-{int(datetime.now(UTC).timestamp())}-{secrets.token_hex(4)}"
    cloned_path = clone_repository(
        repo_url,
        run_name,
        shallow=False,
    )
    prepare_repo_for_diff_scope(Path(cloned_path), diff_base)
    sanitize_git_repository_credentials(Path(cloned_path), public_repo_url(repo_url))
    scope = _resolve_repo_diff_scope(
        {"source_path": cloned_path, "workspace_subdir": None},
        diff_base,
        {},
    )
    return {
        "ok": True,
        "repo_path": cloned_path,
        "scope": scope.to_metadata(),
    }


def _should_activate_auto_scope(
    local_sources: list[dict[str, str]], non_interactive: bool, env: dict[str, str]
) -> bool:
    if not local_sources:
        return False
    if not non_interactive:
        return False
    if not _is_ci_environment(env):
        return False
    if _is_pr_environment(env):
        return True

    for source in local_sources:
        source_path = source.get("source_path")
        if not source_path:
            continue
        repo_path = Path(source_path)
        if not _is_git_repo(repo_path):
            continue
        current_branch = _get_current_branch_name(repo_path)
        default_branch = _resolve_default_branch_name(repo_path, env)
        if current_branch and default_branch and current_branch != default_branch:
            return True
    return False


def _resolve_repo_diff_scope(
    source: dict[str, str], diff_base: str | None, env: dict[str, str]
) -> RepoDiffScope:
    source_path = source.get("source_path", "")
    workspace_subdir = source.get("workspace_subdir")
    repo_path = Path(source_path)

    if not _is_git_repo(repo_path):
        raise ValueError(f"Source is not a git repository: {source_path}")

    if _is_repo_shallow(repo_path):
        raise ValueError(
            "Penthound requires full git history for diff-scope. Please set fetch-depth: 0 "
            "in your CI config."
        )

    base_ref = _resolve_base_ref(repo_path, diff_base, env)
    merge_base_result = _run_git_command(repo_path, ["merge-base", base_ref, "HEAD"], check=False)
    if merge_base_result.returncode != 0:
        stderr = merge_base_result.stderr.strip()
        raise ValueError(
            f"Unable to compute merge-base against '{base_ref}' for '{source_path}'. "
            f"{stderr or 'Ensure the base branch history is fetched and reachable.'}"
        )

    merge_base = merge_base_result.stdout.strip()
    if not merge_base:
        raise ValueError(
            f"Unable to compute merge-base against '{base_ref}' for '{source_path}'. "
            "Ensure the base branch history is fetched and reachable."
        )

    diff_result = _run_git_command_raw(
        repo_path,
        [
            "diff",
            "--name-status",
            "-z",
            "--find-renames",
            "--find-copies",
            f"{merge_base}...HEAD",
        ],
        check=False,
    )
    if diff_result.returncode != 0:
        stderr = diff_result.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(
            f"Unable to resolve changed files for '{source_path}'. "
            f"{stderr or 'Ensure the repository has enough history for diff-scope.'}"
        )

    entries = _parse_name_status_z(diff_result.stdout)
    classified = _classify_diff_entries(entries)
    patch_snippets = _collect_patch_snippets(
        repo_path,
        merge_base,
        classified["analyzable_files"],
    )

    return RepoDiffScope(
        source_path=source_path,
        workspace_subdir=workspace_subdir,
        base_ref=base_ref,
        merge_base=merge_base,
        added_files=classified["added_files"],
        modified_files=classified["modified_files"],
        renamed_files=classified["renamed_files"],
        deleted_files=classified["deleted_files"],
        analyzable_files=classified["analyzable_files"],
        patch_snippets=patch_snippets,
    )


def resolve_diff_scope_context(
    local_sources: list[dict[str, str]],
    scope_mode: str,
    diff_base: str | None,
    non_interactive: bool,
    env: dict[str, str] | None = None,
) -> DiffScopeResult:
    if scope_mode not in _SUPPORTED_SCOPE_MODES:
        raise ValueError(f"Unsupported scope mode: {scope_mode}")

    env_map = dict(os.environ if env is None else env)

    if scope_mode == "full":
        return DiffScopeResult(
            active=False,
            mode=scope_mode,
            metadata={"active": False, "mode": scope_mode},
        )

    if scope_mode == "auto":
        should_activate = _should_activate_auto_scope(local_sources, non_interactive, env_map)
        if not should_activate:
            return DiffScopeResult(
                active=False,
                mode=scope_mode,
                metadata={"active": False, "mode": scope_mode},
            )

    if not local_sources:
        raise ValueError("Diff-scope is active, but no local repository targets were provided.")

    repo_scopes: list[RepoDiffScope] = []
    skipped_non_git: list[str] = []
    skipped_diff_scope: list[str] = []
    for source in local_sources:
        source_path = source.get("source_path")
        if not source_path:
            continue
        if not _is_git_repo(Path(source_path)):
            skipped_non_git.append(source_path)
            continue
        try:
            repo_scopes.append(_resolve_repo_diff_scope(source, diff_base, env_map))
        except ValueError as e:
            if scope_mode == "auto":
                skipped_diff_scope.append(f"{source_path} (diff-scope skipped: {e})")
                continue
            raise

    if not repo_scopes:
        if scope_mode == "auto":
            metadata: dict[str, Any] = {"active": False, "mode": scope_mode}
            if skipped_non_git:
                metadata["skipped_non_git_sources"] = skipped_non_git
            if skipped_diff_scope:
                metadata["skipped_diff_scope_sources"] = skipped_diff_scope
            return DiffScopeResult(active=False, mode=scope_mode, metadata=metadata)

        raise ValueError(
            "Diff-scope is active, but no Git repositories were found. "
            "Use --scope-mode full to disable diff-scope for this run."
        )

    instruction_block = build_diff_scope_instruction(repo_scopes)
    metadata: dict[str, Any] = {
        "active": True,
        "mode": scope_mode,
        "repos": [scope.to_metadata() for scope in repo_scopes],
        "total_repositories": len(repo_scopes),
        "total_analyzable_files": sum(len(scope.analyzable_files) for scope in repo_scopes),
        "total_deleted_files": sum(len(scope.deleted_files) for scope in repo_scopes),
    }
    if skipped_non_git:
        metadata["skipped_non_git_sources"] = skipped_non_git
    if skipped_diff_scope:
        metadata["skipped_diff_scope_sources"] = skipped_diff_scope

    return DiffScopeResult(
        active=True,
        mode=scope_mode,
        instruction_block=instruction_block,
        metadata=metadata,
    )


def _is_http_git_repo(url: str) -> bool:
    check_url = f"{url.rstrip('/')}/info/refs?service=git-upload-pack"
    try:
        req = Request(check_url, headers={"User-Agent": "git/penthound"})  # noqa: S310
        with urlopen(req, timeout=10) as resp:  # noqa: S310  # nosec B310
            return "x-git-upload-pack-advertisement" in resp.headers.get("Content-Type", "")
    except HTTPError as e:
        return e.code == 401
    except (URLError, OSError, ValueError):
        return False


def infer_target_type(target: str) -> tuple[str, dict[str, str]]:  # noqa: PLR0911, PLR0912
    if not target or not isinstance(target, str):
        raise ValueError("Target must be a non-empty string")

    target = target.strip()

    if target.startswith("git@"):
        return "repository", {"target_repo": target}

    if target.startswith("git://"):
        return "repository", {"target_repo": target}

    parsed = urlparse(target)
    if parsed.scheme in ("http", "https"):
        if parsed.username or parsed.password:
            return "repository", {"target_repo": target}
        if parsed.path.rstrip("/").endswith(".git"):
            return "repository", {"target_repo": target}
        if parsed.query or parsed.fragment:
            return "web_application", {"target_url": target}
        path_segments = [s for s in parsed.path.split("/") if s]
        if len(path_segments) >= 2 and _is_http_git_repo(target):
            return "repository", {"target_repo": target}
        return "web_application", {"target_url": target}

    try:
        ip_obj = ipaddress.ip_address(target)
    except ValueError:
        pass
    else:
        return "ip_address", {"target_ip": str(ip_obj)}

    path = Path(target).expanduser()
    try:
        if path.exists():
            if path.is_dir():
                return "local_code", {"target_path": str(path.resolve())}
            raise ValueError(f"Path exists but is not a directory: {target}")
    except (OSError, RuntimeError) as e:
        raise ValueError(f"Invalid path: {target} - {e!s}") from e

    if target.endswith(".git"):
        return "repository", {"target_repo": target}

    if "/" in target:
        host_part, _, path_part = target.partition("/")
        if "." in host_part and not host_part.startswith(".") and path_part:
            full_url = f"https://{target}"
            if _is_http_git_repo(full_url):
                return "repository", {"target_repo": full_url}
            return "web_application", {"target_url": full_url}

    if "." in target and "/" not in target and not target.startswith("."):
        parts = target.split(".")
        if len(parts) >= 2 and all(p and p.strip() for p in parts):
            return "web_application", {"target_url": f"https://{target}"}

    raise ValueError(
        f"Invalid target: {target}\n"
        "Target must be one of:\n"
        "- A valid URL (http:// or https://)\n"
        "- A Git repository URL (https://host/org/repo or git@host:org/repo.git)\n"
        "- A local directory path\n"
        "- A domain name (e.g., example.com)\n"
        "- An IP address (e.g., 192.168.1.10)"
    )


def resolve_local_code_path(path_str: str) -> str:
    """Resolve a local_code target, or raise ValueError if scans may not read it.

    The directory is copied into the sandbox, so an unrestricted path would hand the
    server's own files (saved keys, service-account token) to anyone who can scan.
    """
    from penthound.config import Config

    configured_root = Config.get("penthound_local_code_root")
    if not configured_root:
        raise ValueError(
            "Local directory targets are disabled. Set PENTHOUND_LOCAL_CODE_ROOT on the "
            "server to allow directories under it."
        )

    root = Path(configured_root).expanduser().resolve()
    path = Path(path_str).resolve()
    if not path.is_relative_to(root):
        raise ValueError(f"Local directory targets must be inside {root}")

    for private in (
        Config.config_dir(),
        Path("/var/run/secrets"),
        Path("/run/secrets"),
        Path("/proc"),
        Path("/sys"),
    ):
        resolved = private.resolve()
        if path.is_relative_to(resolved) or resolved.is_relative_to(path):
            raise ValueError(f"{path} holds server credentials and can't be scanned")
    return str(path)


def sanitize_name(name: str) -> str:
    sanitized = re.sub(r"[^A-Za-z0-9._-]", "-", name.strip())
    # "." and ".." would escape the directory this name is joined to.
    return sanitized if sanitized.strip(".") else "target"


def derive_repo_base_name(repo_url: str) -> str:
    if repo_url.endswith("/"):
        repo_url = repo_url[:-1]

    if ":" in repo_url and repo_url.startswith("git@"):
        path_part = repo_url.split(":", 1)[1]
    else:
        path_part = urlparse(repo_url).path or repo_url

    candidate = path_part.split("/")[-1]
    if candidate.endswith(".git"):
        candidate = candidate[:-4]

    return sanitize_name(candidate or "repository")


def derive_local_base_name(path_str: str) -> str:
    try:
        base = Path(path_str).resolve().name
    except (OSError, RuntimeError):
        base = Path(path_str).name
    return sanitize_name(base or "workspace")


def assign_workspace_subdirs(targets_info: list[dict[str, Any]]) -> None:
    name_counts: dict[str, int] = {}

    for target in targets_info:
        target_type = target["type"]
        details = target["details"]

        base_name: str | None = None
        if target_type == "repository":
            base_name = derive_repo_base_name(details["target_repo"])
        elif target_type == "local_code":
            base_name = derive_local_base_name(details.get("target_path", "local"))

        if base_name is None:
            continue

        count = name_counts.get(base_name, 0) + 1
        name_counts[base_name] = count

        workspace_subdir = base_name if count == 1 else f"{base_name}-{count}"

        details["workspace_subdir"] = workspace_subdir


def collect_local_sources(targets_info: list[dict[str, Any]]) -> list[dict[str, str]]:
    local_sources: list[dict[str, str]] = []

    for target_info in targets_info:
        details = target_info["details"]
        workspace_subdir = details.get("workspace_subdir")

        if target_info["type"] == "local_code" and "target_path" in details:
            local_sources.append(
                {
                    "source_path": details["target_path"],
                    "workspace_subdir": workspace_subdir,
                }
            )

        elif target_info["type"] == "repository" and "cloned_repo_path" in details:
            local_sources.append(
                {
                    "source_path": details["cloned_repo_path"],
                    "workspace_subdir": workspace_subdir,
                }
            )

    return local_sources


def _is_localhost_host(host: str) -> bool:
    host_lower = host.lower().strip("[]")

    if host_lower in ("localhost", "0.0.0.0", "::1"):  # nosec B104
        return True

    try:
        ip = ipaddress.ip_address(host_lower)
        if isinstance(ip, ipaddress.IPv4Address):
            return ip.is_loopback  # 127.0.0.0/8
        if isinstance(ip, ipaddress.IPv6Address):
            return ip.is_loopback  # ::1
    except ValueError:
        pass

    return False


def rewrite_localhost_targets(targets_info: list[dict[str, Any]], host_gateway: str) -> None:
    from yarl import URL  # type: ignore[import-not-found]

    for target_info in targets_info:
        target_type = target_info.get("type")
        details = target_info.get("details", {})

        if target_type == "web_application":
            target_url = details.get("target_url", "")
            try:
                url = URL(target_url)
            except (ValueError, TypeError):
                continue

            if url.host and _is_localhost_host(url.host):
                details["target_url"] = str(url.with_host(host_gateway))

        elif target_type == "ip_address":
            target_ip = details.get("target_ip", "")
            if target_ip and _is_localhost_host(target_ip):
                details["target_ip"] = host_gateway


# Repository utilities
class RepositoryCloneError(Exception):
    """Raised when git clone fails (safe for web API; never embed secrets in message)."""

    def __init__(self, message: str, repo_url: str, stderr: str | None = None) -> None:
        self.repo_url = repo_url
        self.stderr = stderr
        super().__init__(message)


def _git_clone_username(host: str) -> str:
    host_lower = host.lower()
    if "gitlab" in host_lower:
        return "oauth2"
    return "x-access-token"


def _ssh_repo_to_https(repo_url: str) -> str:
    """Convert git@host:org/repo.git to https://host/org/repo.git"""
    if not repo_url.startswith("git@"):
        return repo_url
    without_prefix = repo_url[4:]
    host_part, _, path_part = without_prefix.partition(":")
    path_part = path_part.lstrip("/")
    if path_part.endswith(".git"):
        path_part = path_part[:-4]
    return f"https://{host_part}/{path_part}.git"


def _trusted_git_hosts() -> set[str]:
    from penthound.config import Config

    hosts = (Config.get("penthound_git_hosts") or "").split(",")
    return {host.strip().lower() for host in hosts if host.strip()}


_GIT_HOST_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?")


def _clone_network_config(clone_url: str) -> list[str]:
    """Return ``git clone`` options that keep it on the host we checked.

    Raises ValueError for non-http(s) URLs (local paths, file://, ssh://) and for
    untrusted hosts that resolve to a non-public address. Those hosts are also pinned
    to the checked addresses with redirects off, so neither DNS rebinding nor a
    redirect can lead to an internal service. ``--config`` persists into the clone,
    which covers the later fetch as well.
    """
    parsed = urlparse(clone_url)
    host = parsed.hostname or ""
    if (
        parsed.scheme not in ("http", "https")
        or not _GIT_HOST_RE.fullmatch(host)
        # urlparse and git disagree about where the host ends in such URLs.
        or re.search(r"[\s\\\x00-\x1f\x7f]", clone_url)
    ):
        raise ValueError(
            "Unsupported repository URL. Use https://host/org/repo or git@host:org/repo.git"
        )
    if host in _trusted_git_hosts():
        return []

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as e:
        raise ValueError(f"Could not resolve repository host {host}") from e
    addresses = list(dict.fromkeys(str(info[4][0]) for info in infos))
    for address in addresses:
        ip = ipaddress.ip_address(address)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if not ip.is_global or ip.is_multicast:
            raise ValueError(
                f"Repository host {host} resolves to a non-public address. If it is a "
                "trusted Git server, add it to PENTHOUND_GIT_HOSTS."
            )
    return [
        "--config",
        "http.followRedirects=false",
        "--config",
        f"http.curloptResolve={host}:{port}:{','.join(addresses)}",
    ]


def build_authenticated_repo_url(repo_url: str, pat: str | None) -> str:
    """Return a clone URL with the PAT embedded, for trusted HTTPS hosts only.

    Never log the result.
    """
    url = repo_url.strip()
    if url.startswith("git@"):
        url = _ssh_repo_to_https(url)

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return url

    if parsed.username or parsed.password:
        return url

    if not pat or parsed.scheme != "https" or parsed.hostname not in _trusted_git_hosts():
        return url

    username = _git_clone_username(parsed.hostname or "")
    safe_path = parsed.path or ""
    if not safe_path.endswith(".git") and safe_path.count("/") >= 2:
        safe_path = f"{safe_path.rstrip('/')}.git"

    netloc = f"{username}:{pat}@{parsed.hostname}"
    if parsed.port:
        netloc = f"{username}:{pat}@{parsed.hostname}:{parsed.port}"

    return f"{parsed.scheme}://{netloc}{safe_path}"


def _strip_credentials_from_url(url: str) -> str:
    """Remove embedded username/password from a git remote URL."""
    value = url.strip()
    if not value:
        return value
    if value.startswith("git@"):
        return _ssh_repo_to_https(value)

    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https"):
        return value

    if not parsed.username and not parsed.password:
        return value

    hostname = parsed.hostname or ""
    netloc = f"{hostname}:{parsed.port}" if parsed.port else hostname
    path = parsed.path or ""
    query = f"?{parsed.query}" if parsed.query else ""
    fragment = f"#{parsed.fragment}" if parsed.fragment else ""
    return f"{parsed.scheme}://{netloc}{path}{query}{fragment}"


def public_repo_url(repo_url: str) -> str:
    """Normalize to credential-free HTTPS URL for storage in .git/config."""
    return _strip_credentials_from_url(repo_url.strip())


_GIT_CONFIG_URL_LINE = re.compile(r"^(\s*url\s*=\s*)(.+?)\s*$")


def _scrub_git_config_file(config_path: Path) -> None:
    if not config_path.is_file():
        return

    try:
        content = config_path.read_text(encoding="utf-8")
    except OSError:
        return

    changed = False
    new_lines: list[str] = []
    for line in content.splitlines():
        match = _GIT_CONFIG_URL_LINE.match(line)
        if match:
            prefix, raw_url = match.groups()
            clean_url = _strip_credentials_from_url(raw_url)
            if clean_url != raw_url:
                changed = True
            new_lines.append(f"{prefix}{clean_url}")
        else:
            new_lines.append(line)

    if not changed:
        return

    trailing_newline = "\n" if content.endswith("\n") else ""
    try:
        config_path.write_text("\n".join(new_lines) + trailing_newline, encoding="utf-8")
    except OSError:
        return


def sanitize_git_repository_credentials(repo_path: Path, public_url: str) -> None:
    """Rewrite origin and scrub submodule remotes so PATs are not stored on disk."""
    repo_path = Path(repo_path)
    if not repo_path.is_dir():
        return

    clean_public_url = public_repo_url(public_url)
    origin_check = _run_git_command(repo_path, ["remote", "get-url", "origin"], check=False)
    if origin_check.returncode == 0:
        _run_git_command(
            repo_path,
            ["remote", "set-url", "origin", clean_public_url],
            check=False,
        )

    _scrub_git_config_file(repo_path / ".git" / "config")

    modules_dir = repo_path / ".git" / "modules"
    if modules_dir.is_dir():
        for submodule_config in modules_dir.glob("*/config"):
            _scrub_git_config_file(submodule_config)


def clone_repository(
    repo_url: str,
    run_name: str,
    dest_name: str | None = None,
    *,
    pat: str | None = None,
    branch: str | None = None,
    shallow: bool = True,
) -> str:
    from penthound.config import Config

    display_url = repo_url.strip()
    if pat is None:
        pat = Config.get("penthound_git_pat")

    clone_url = build_authenticated_repo_url(display_url, pat)
    network_config = _clone_network_config(clone_url)

    git_executable = shutil.which("git")
    if git_executable is None:
        msg = "Git executable not found in PATH"
        raise RepositoryCloneError(msg, display_url)

    temp_dir = Path(tempfile.gettempdir()) / "penthound_repos" / run_name
    temp_dir.mkdir(parents=True, exist_ok=True)

    if dest_name:
        repo_name = dest_name
    else:
        repo_name = derive_repo_base_name(display_url)

    clone_path = temp_dir / repo_name
    if clone_path.resolve().parent != temp_dir.resolve():
        raise ValueError(f"Invalid clone directory name: {repo_name!r}")

    if clone_path.exists():
        shutil.rmtree(clone_path)

    clone_cmd = [git_executable, "-c", "credential.helper=", "clone", *network_config]
    if shallow:
        clone_cmd.extend(["--depth", "1"])
    if branch:
        clone_cmd.extend(["--branch", branch])
    clone_cmd.extend(["--", clone_url, str(clone_path)])

    try:
        subprocess.run(  # noqa: S603
            clone_cmd,
            capture_output=True,
            text=True,
            check=True,
        )
        return str(clone_path.absolute())

    except subprocess.CalledProcessError as e:
        stderr = e.stderr if hasattr(e, "stderr") and e.stderr else str(e)
        message = f"Could not clone repository: {display_url}"
        raise RepositoryCloneError(message, display_url, stderr=stderr) from e


# Docker utilities
def check_docker_connection() -> Any:
    try:
        from penthound.runtime.docker_runtime import create_docker_client

        return create_docker_client()
    except ImportError:
        pass
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(
            "Cannot connect to Docker daemon. "
            "Ensure Docker Desktop is installed and running, then try again."
        ) from e
    try:
        return docker.from_env()
    except DockerException as e:
        raise RuntimeError(
            "Cannot connect to Docker daemon. "
            "Ensure Docker Desktop is installed and running, then try again."
        ) from e


def image_exists(client: Any, image_name: str) -> bool:
    try:
        client.images.get(image_name)
    except ImageNotFound:
        return False
    else:
        return True


# LLM utilities
def validate_llm_response(response: Any) -> None:
    if not response or not response.choices or not response.choices[0].message.content:
        raise RuntimeError("Invalid response from LLM")


def validate_config_file(config_path: str) -> Path:
    path = Path(config_path)

    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")

    if path.suffix != ".json":
        raise ValueError("Config file must be a .json file")

    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON in config file: {e}") from e

    if not isinstance(data, dict):
        raise TypeError("Config file must contain a JSON object")

    if "env" not in data or not isinstance(data.get("env"), dict):
        raise TypeError("Config file must have an 'env' object")

    return path
