"""Copy parent run memory into a rerun child run directory."""

from __future__ import annotations

import json
import logging
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)

_MANIFEST_FILE = "run_memory.json"


def copy_parent_run_memory(
    parent_dir: Path,
    child_dir: Path,
    *,
    parent_run_id: str,
    include_prior_reports: bool = True,
) -> dict[str, Any]:
    """Best-effort copy of parent wiki, notes, and prior finding reports into child run."""
    child_dir.mkdir(parents=True, exist_ok=True)

    stats: dict[str, Any] = {
        "parent_run_id": parent_run_id,
        "copied_at": datetime.now(UTC).isoformat(),
        "notes_events": 0,
        "wiki_files": [],
        "prior_report_files": [],
    }

    notes_events = _copy_notes(parent_dir, child_dir)
    stats["notes_events"] = notes_events

    wiki_files = _copy_wiki(parent_dir, child_dir)
    stats["wiki_files"] = wiki_files

    if include_prior_reports:
        prior_files = _copy_prior_reports(parent_dir, child_dir)
        stats["prior_report_files"] = prior_files

    try:
        manifest_path = child_dir / _MANIFEST_FILE
        manifest_path.write_text(
            json.dumps(stats, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
    except OSError:
        logger.warning(
            "Failed to write run_memory.json for rerun of %s", parent_run_id, exc_info=True
        )

    return stats


def _copy_notes(parent_dir: Path, child_dir: Path) -> int:
    source = parent_dir / "notes" / "notes.jsonl"
    if not source.is_file():
        return 0

    try:
        dest_dir = child_dir / "notes"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / "notes.jsonl"
        shutil.copy2(source, dest)
        return sum(1 for line in dest.read_text(encoding="utf-8").splitlines() if line.strip())
    except OSError:
        logger.warning("Failed to copy notes from %s", parent_dir, exc_info=True)
        return 0


def _copy_wiki(parent_dir: Path, child_dir: Path) -> list[str]:
    source_dir = parent_dir / "wiki"
    if not source_dir.is_dir():
        return []

    copied: list[str] = []
    try:
        dest_dir = child_dir / "wiki"
        dest_dir.mkdir(parents=True, exist_ok=True)
        for wiki_path in sorted(source_dir.glob("*.md")):
            if not wiki_path.is_file():
                continue
            shutil.copy2(wiki_path, dest_dir / wiki_path.name)
            copied.append(wiki_path.name)
    except OSError:
        logger.warning("Failed to copy wiki from %s", parent_dir, exc_info=True)
        return copied

    return copied


def _copy_prior_reports(parent_dir: Path, child_dir: Path) -> list[str]:
    source_dir = parent_dir / "vulnerabilities"
    if not source_dir.is_dir():
        return []

    copied: list[str] = []
    try:
        dest_dir = child_dir / "prior_findings"
        dest_dir.mkdir(parents=True, exist_ok=True)
        for report_path in sorted(source_dir.glob("vuln-*.md")):
            if not report_path.is_file():
                continue
            shutil.copy2(report_path, dest_dir / report_path.name)
            copied.append(report_path.name)
    except OSError:
        logger.warning("Failed to copy prior reports from %s", parent_dir, exc_info=True)
        return copied

    return copied
