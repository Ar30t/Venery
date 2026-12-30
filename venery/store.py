"""SQLite-backed persistence for shared Assets and Findings.

A single file DB (no external infra). Connections are opened per operation so the
store is safe to call from FastAPI's threadpool. The DB path is
``VENERY_DB_PATH`` if set, else ``~/.penthound/venery.db``.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from venery.models import Asset, Finding


_SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    identifier TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    metadata TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(kind, identifier)
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    asset_id TEXT,
    source TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'open',
    description TEXT NOT NULL DEFAULT '',
    metadata TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(asset_id) REFERENCES assets(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset_id);
CREATE INDEX IF NOT EXISTS idx_findings_source ON findings(source);
CREATE TABLE IF NOT EXISTS threat_models (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    content_hash TEXT NOT NULL DEFAULT '',
    model_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(asset_id, version),
    FOREIGN KEY(asset_id) REFERENCES assets(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_tm_asset ON threat_models(asset_id);
CREATE TABLE IF NOT EXISTS code_context_cache (
    cache_key TEXT PRIMARY KEY,
    owner TEXT NOT NULL DEFAULT '',
    repo TEXT NOT NULL DEFAULT '',
    tree_sha TEXT NOT NULL DEFAULT '',
    digest TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ccc_created ON code_context_cache(created_at);
CREATE TABLE IF NOT EXISTS dojo_links (
    asset_id TEXT PRIMARY KEY,
    product_id INTEGER,
    engagement_id INTEGER,
    test_id INTEGER,
    last_pushed_version INTEGER NOT NULL DEFAULT 0,
    last_pushed_count INTEGER NOT NULL DEFAULT 0,
    last_pushed_severities TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL,
    FOREIGN KEY(asset_id) REFERENCES assets(id) ON DELETE CASCADE
);
"""


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _new_id() -> str:
    return uuid.uuid4().hex


# Bound the code-context cache so a long-lived DB can't grow without limit; each
# digest is up to ~MAX_TOTAL_CHARS. Oldest entries are evicted past this many rows.
_CODE_CACHE_MAX_ROWS = 300


class Store:
    """Thin persistence layer over SQLite for Assets and Findings."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._explicit_path = Path(db_path) if db_path else None
        self._ready = False

    def _path(self) -> Path:
        if self._explicit_path:
            return self._explicit_path
        env = os.environ.get("VENERY_DB_PATH")
        if env:
            return Path(env)
        return Path.home() / ".penthound" / "venery.db"

    def _connect(self) -> sqlite3.Connection:
        path = self._path()
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        # Make concurrent writers (the store is a process-wide singleton shared
        # across the job threadpool) wait for the lock instead of racing/erroring.
        conn.execute("PRAGMA busy_timeout = 5000")
        if not self._ready:
            conn.executescript(_SCHEMA)
            conn.commit()
            self._ready = True
        return conn

    # ---- Assets ---------------------------------------------------------- #
    def upsert_asset(
        self,
        kind: str,
        identifier: str,
        name: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> Asset:
        """Insert by (kind, identifier), or update name/metadata if it exists."""
        now = _now()
        meta = json.dumps(metadata or {})
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT id FROM assets WHERE kind = ? AND identifier = ?",
                (kind, identifier),
            ).fetchone()
            if row:
                conn.execute(
                    "UPDATE assets SET name = ?, metadata = ?, updated_at = ? WHERE id = ?",
                    (name, meta, now, row["id"]),
                )
                asset_id = row["id"]
            else:
                asset_id = _new_id()
                conn.execute(
                    "INSERT INTO assets (id, kind, identifier, name, metadata, created_at,"
                    " updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (asset_id, kind, identifier, name, meta, now, now),
                )
            conn.commit()
            return self._get_asset(conn, asset_id)  # type: ignore[return-value]
        finally:
            conn.close()

    def _get_asset(self, conn: sqlite3.Connection, asset_id: str) -> Asset | None:
        row = conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
        return _row_to_asset(row) if row else None

    def get_asset(self, asset_id: str) -> Asset | None:
        conn = self._connect()
        try:
            return self._get_asset(conn, asset_id)
        finally:
            conn.close()

    def find_asset(self, kind: str, identifier: str) -> Asset | None:
        """Look up an asset by its (kind, identifier) natural key WITHOUT creating it
        (read-only counterpart to :meth:`upsert_asset`). None when it doesn't exist."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM assets WHERE kind = ? AND identifier = ?",
                (kind, identifier),
            ).fetchone()
            return _row_to_asset(row) if row else None
        finally:
            conn.close()

    def list_assets(self) -> list[Asset]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM assets ORDER BY updated_at DESC").fetchall()
            return [_row_to_asset(r) for r in rows]
        finally:
            conn.close()

    def delete_asset(self, asset_id: str) -> bool:
        conn = self._connect()
        try:
            cur = conn.execute("DELETE FROM assets WHERE id = ?", (asset_id,))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    # ---- Findings -------------------------------------------------------- #
    def add_finding(
        self,
        title: str,
        *,
        source: str = "manual",
        asset_id: str | None = None,
        category: str = "",
        severity: str = "medium",
        status: str = "open",
        description: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> Finding:
        now = _now()
        fid = _new_id()
        conn = self._connect()
        try:
            conn.execute(
                "INSERT INTO findings (id, asset_id, source, category, title, severity,"
                " status, description, metadata, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    fid,
                    asset_id,
                    source,
                    category,
                    title,
                    severity,
                    status,
                    description,
                    json.dumps(metadata or {}),
                    now,
                    now,
                ),
            )
            conn.commit()
            return _row_to_finding(
                conn.execute("SELECT * FROM findings WHERE id = ?", (fid,)).fetchone()
            )
        finally:
            conn.close()

    def add_findings(self, findings: list[dict[str, Any]]) -> int:
        """Bulk-insert findings in a single transaction (one commit/fsync).

        Each item uses the same keys as :meth:`add_finding`'s keyword arguments
        (``title`` required; the rest fall back to the same defaults). Returns the
        number of rows inserted. Snapshot-replace flows (e.g. Lymer) write a
        whole register at once, where a connection + commit per row was the cost.
        """
        if not findings:
            return 0
        now = _now()
        rows = [
            (
                _new_id(),
                f.get("asset_id"),
                f.get("source", "manual"),
                f.get("category", ""),
                f["title"],
                f.get("severity", "medium"),
                f.get("status", "open"),
                f.get("description", ""),
                json.dumps(f.get("metadata") or {}),
                now,
                now,
            )
            for f in findings
        ]
        conn = self._connect()
        try:
            conn.executemany(
                "INSERT INTO findings (id, asset_id, source, category, title, severity,"
                " status, description, metadata, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
            conn.commit()
            return len(rows)
        finally:
            conn.close()

    def list_findings(
        self,
        *,
        asset_id: str | None = None,
        source: str | None = None,
        status: str | None = None,
        severity: str | None = None,
    ) -> list[Finding]:
        clauses: list[str] = []
        params: list[Any] = []
        for col, val in (
            ("asset_id", asset_id),
            ("source", source),
            ("status", status),
            ("severity", severity),
        ):
            if val is not None:
                clauses.append(f"{col} = ?")
                params.append(val)
        # `clauses` is built only from a fixed column allow-list above; all values
        # are bound via `?` params — no user input reaches the SQL string.
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        conn = self._connect()
        try:
            rows = conn.execute(
                f"SELECT * FROM findings{where} ORDER BY created_at DESC",  # noqa: S608
                params,
            ).fetchall()
            return [_row_to_finding(r) for r in rows]
        finally:
            conn.close()

    def get_finding(self, finding_id: str) -> Finding | None:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            return _row_to_finding(row) if row else None
        finally:
            conn.close()

    def set_finding_status(self, finding_id: str, status: str) -> Finding | None:
        conn = self._connect()
        try:
            conn.execute(
                "UPDATE findings SET status = ?, updated_at = ? WHERE id = ?",
                (status, _now(), finding_id),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            return _row_to_finding(row) if row else None
        finally:
            conn.close()

    def delete_findings(self, *, asset_id: str, source: str) -> int:
        """Clear a module's findings for an asset (snapshot-replace semantics)."""
        conn = self._connect()
        try:
            cur = conn.execute(
                "DELETE FROM findings WHERE asset_id = ? AND source = ?",
                (asset_id, source),
            )
            conn.commit()
            return cur.rowcount
        finally:
            conn.close()

    # ---- Threat-model version history ------------------------------------ #
    def add_threat_model(self, asset_id: str, model_json: str) -> int:
        """Append a versioned snapshot of an asset's full threat model and return
        its version number. If the content is byte-identical to the latest snapshot
        (a re-model with no change), the existing version is returned and nothing is
        written — so history records real changes, not redundant re-runs."""
        content_hash = hashlib.sha256(model_json.encode("utf-8")).hexdigest()
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT version, content_hash FROM threat_models WHERE asset_id = ?"
                " ORDER BY version DESC LIMIT 1",
                (asset_id,),
            ).fetchone()
            latest = row["version"] if row else 0
            if row and row["content_hash"] == content_hash:
                return latest
            version = latest + 1
            conn.execute(
                "INSERT INTO threat_models (id, asset_id, version, content_hash,"
                " model_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (_new_id(), asset_id, version, content_hash, model_json, _now()),
            )
            conn.commit()
            return version
        finally:
            conn.close()

    def list_threat_model_versions(self, asset_id: str) -> list[dict[str, Any]]:
        """Version metadata (no payload), newest first."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT version, created_at FROM threat_models WHERE asset_id = ?"
                " ORDER BY version DESC",
                (asset_id,),
            ).fetchall()
            return [{"version": r["version"], "created_at": r["created_at"]} for r in rows]
        finally:
            conn.close()

    def get_threat_model(self, asset_id: str, version: int | None = None) -> dict[str, Any] | None:
        """Full snapshot for a version (latest when version is None)."""
        conn = self._connect()
        try:
            if version is None:
                row = conn.execute(
                    "SELECT version, model_json, created_at FROM threat_models"
                    " WHERE asset_id = ? ORDER BY version DESC LIMIT 1",
                    (asset_id,),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT version, model_json, created_at FROM threat_models"
                    " WHERE asset_id = ? AND version = ?",
                    (asset_id, version),
                ).fetchone()
            if not row:
                return None
            return {
                "version": row["version"],
                "created_at": row["created_at"],
                "model": json.loads(row["model_json"]),
            }
        finally:
            conn.close()

    def list_threat_model_assets(self) -> list[dict[str, Any]]:
        """Assets that have at least one persisted threat model, most recently
        modeled first. One lightweight summary row per asset (no model payload) so
        the UI can browse and reopen past models durably — unlike the in-memory job
        records, this survives a restart and the job-retention cap. Threat count is
        the current live register (retired-pending-review threats excluded)."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT a.id, a.kind, a.identifier, a.name, a.created_at,
                       (SELECT COUNT(*) FROM threat_models tm WHERE tm.asset_id = a.id)
                           AS versions,
                       (SELECT MAX(tm.version) FROM threat_models tm WHERE tm.asset_id = a.id)
                           AS latest_version,
                       (SELECT MAX(tm.created_at) FROM threat_models tm WHERE tm.asset_id = a.id)
                           AS last_modeled_at,
                       (SELECT COUNT(*) FROM findings f
                            WHERE f.asset_id = a.id AND f.source = 'lymer'
                              AND f.status != 'retired-pending-review') AS threats
                FROM assets a
                WHERE EXISTS (SELECT 1 FROM threat_models tm WHERE tm.asset_id = a.id)
                ORDER BY last_modeled_at DESC, a.created_at DESC, a.id
                """
            ).fetchall()
            return [
                {
                    "asset_id": r["id"],
                    "kind": r["kind"],
                    "identifier": r["identifier"],
                    "name": r["name"],
                    "created_at": r["created_at"],
                    "last_modeled_at": r["last_modeled_at"],
                    "versions": r["versions"],
                    "latest_version": r["latest_version"],
                    "threats": r["threats"],
                }
                for r in rows
            ]
        finally:
            conn.close()

    # ---- Code-context cache --------------------------------------------- #
    def get_code_context(self, cache_key: str) -> str | None:
        """Return a cached repo code-context digest, or None. The key is fully
        content-addressed (tree SHA + selection/budget config), so a hit is
        byte-identical to a fresh fetch."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT digest FROM code_context_cache WHERE cache_key = ?", (cache_key,)
            ).fetchone()
            return row["digest"] if row else None
        finally:
            conn.close()

    def put_code_context(
        self,
        cache_key: str,
        digest: str,
        *,
        owner: str = "",
        repo: str = "",
        tree_sha: str = "",
    ) -> None:
        """Store a code-context digest and evict oldest rows past the cap. Idempotent
        by cache_key (re-put refreshes recency)."""
        conn = self._connect()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO code_context_cache"
                " (cache_key, owner, repo, tree_sha, digest, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (cache_key, owner, repo, tree_sha, digest, _now()),
            )
            conn.execute(
                "DELETE FROM code_context_cache WHERE cache_key NOT IN"
                " (SELECT cache_key FROM code_context_cache ORDER BY created_at DESC LIMIT ?)",
                (_CODE_CACHE_MAX_ROWS,),
            )
            conn.commit()
        finally:
            conn.close()

    # ---- DefectDojo link (Lymer push bookkeeping) ------------------ #
    def get_dojo_link(self, asset_id: str) -> dict[str, Any] | None:
        """Cached DefectDojo product/engagement/test ids + last-push state for an asset,
        or None if this asset has never been pushed."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM dojo_links WHERE asset_id = ?", (asset_id,)
            ).fetchone()
            if not row:
                return None
            return {
                "asset_id": row["asset_id"],
                "product_id": row["product_id"],
                "engagement_id": row["engagement_id"],
                "test_id": row["test_id"],
                "last_pushed_version": row["last_pushed_version"],
                "last_pushed_count": row["last_pushed_count"],
                "last_pushed_severities": json.loads(row["last_pushed_severities"] or "{}"),
            }
        finally:
            conn.close()

    def upsert_dojo_link(self, asset_id: str, **fields: Any) -> None:
        """Create or update an asset's DefectDojo link. Only the provided fields are
        changed (read-merge-write); ``last_pushed_severities`` is stored as JSON."""
        current = self.get_dojo_link(asset_id) or {
            "product_id": None,
            "engagement_id": None,
            "test_id": None,
            "last_pushed_version": 0,
            "last_pushed_count": 0,
            "last_pushed_severities": {},
        }
        merged = {**current, **{k: v for k, v in fields.items() if v is not None}}
        conn = self._connect()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO dojo_links (asset_id, product_id, engagement_id,"
                " test_id, last_pushed_version, last_pushed_count, last_pushed_severities,"
                " updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    asset_id,
                    merged.get("product_id"),
                    merged.get("engagement_id"),
                    merged.get("test_id"),
                    int(merged.get("last_pushed_version") or 0),
                    int(merged.get("last_pushed_count") or 0),
                    json.dumps(merged.get("last_pushed_severities") or {}),
                    _now(),
                ),
            )
            conn.commit()
        finally:
            conn.close()

    # ---- Maintenance ----------------------------------------------------- #
    def clear_all(self) -> dict[str, int]:
        """Wipe every finding and asset (full reset of the shared store).

        Used by the "Clear reports" action in the UI. Returns the number of rows
        removed from each table.
        """
        conn = self._connect()
        try:
            findings = conn.execute("DELETE FROM findings").rowcount
            threat_models = conn.execute("DELETE FROM threat_models").rowcount
            assets = conn.execute("DELETE FROM assets").rowcount
            conn.commit()
            return {"findings": findings, "threat_models": threat_models, "assets": assets}
        finally:
            conn.close()


def _row_to_asset(row: sqlite3.Row) -> Asset:
    return Asset(
        id=row["id"],
        kind=row["kind"],
        identifier=row["identifier"],
        name=row["name"],
        metadata=json.loads(row["metadata"] or "{}"),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_finding(row: sqlite3.Row) -> Finding:
    metadata = json.loads(row["metadata"] or "{}")
    return Finding(
        id=row["id"],
        asset_id=row["asset_id"],
        source=row["source"],
        category=row["category"],
        title=row["title"],
        severity=row["severity"],
        status=row["status"],
        description=row["description"],
        # Hydrate the cross-system correlation key from metadata so read-back findings carry
        # it onto Finding.stable_id — without this, correlate()'s deterministic stable_id tier
        # is dormant (every store-read finding had stable_id=None). `or None` normalizes a
        # blank/absent value to None so the keyword fallback engages exactly as before.
        stable_id=metadata.get("stable_id") or None,
        metadata=metadata,
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


# Module-level singleton used across the app.
store = Store()
