"""SQLite storage backend for MacSOC.

Implements the First.md §6.2 database requirements:

* SQLite with migrations and a ``schema_version`` table
* Foreign-key constraints and WAL journaling
* Transactions per collection session
* Query indexes on the commonly filtered columns
* Retention configuration and purging
* Integrity validation (``PRAGMA integrity_check`` + foreign-key check)
* Export and backup

No passwords, tokens, cookies, or auth secrets are ever stored (First.md §6.2,
§12).
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

_DDL = """
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS module_runs (
    run_id TEXT PRIMARY KEY,
    module_id TEXT NOT NULL,
    module_version TEXT NOT NULL,
    host_id TEXT,
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    execution_status TEXT NOT NULL,
    permission_context TEXT,
    configuration TEXT,
    collection_gaps TEXT,
    errors TEXT,
    statistics TEXT
);

CREATE TABLE IF NOT EXISTS observations (
    observation_id TEXT PRIMARY KEY,
    module_id TEXT NOT NULL,
    source TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    object_type TEXT NOT NULL,
    object_identifier TEXT NOT NULL,
    attributes TEXT,
    evidence_reference TEXT,
    run_id TEXT,
    FOREIGN KEY (run_id) REFERENCES module_runs(run_id)
);

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    process_identity TEXT,
    user_identity TEXT,
    object_identity TEXT,
    event_source TEXT,
    raw_evidence_reference TEXT,
    run_id TEXT,
    FOREIGN KEY (run_id) REFERENCES module_runs(run_id)
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',
    first_seen TEXT NOT NULL,
    last_seen TEXT,
    related_observations TEXT,
    evidence_references TEXT,
    explanation TEXT,
    recommended_actions TEXT,
    "references" TEXT
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    original_path TEXT NOT NULL,
    collected_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL DEFAULT 0,
    collected_at TEXT NOT NULL,
    collection_method TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    metadata TEXT,
    integrity_status TEXT NOT NULL DEFAULT 'unverified'
);

CREATE TABLE IF NOT EXISTS iocs (
    ioc_id TEXT PRIMARY KEY,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    source TEXT NOT NULL,
    confidence TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT,
    expiration TEXT,
    tags TEXT
);

CREATE INDEX IF NOT EXISTS idx_observations_module ON observations(module_id);
CREATE INDEX IF NOT EXISTS idx_observations_run ON observations(run_id);
CREATE INDEX IF NOT EXISTS idx_observations_ts ON observations(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_findings_module ON findings(module_id);
CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings(rule_id);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_evidence_source ON evidence(source);
CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(indicator_value);
"""

_MIGRATION_V1 = _DDL


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _json(value: Any) -> str | None:
    if value is None:
        return None
    return json.dumps(value, default=str)


def _parse_json(value: str | None) -> Any:
    if value is None:
        return None
    return json.loads(value)


class Database:
    """SQLite database for MacSOC collection data."""

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: sqlite3.Connection | None = None
        self._session_depth: int = 0

    # ------------------------------------------------------------------ connection

    def connect(self) -> sqlite3.Connection:
        if self._conn is None:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA synchronous=NORMAL")
            self._conn = conn
            self.migrate()
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    # ------------------------------------------------------------------ migrations

    def migrate(self) -> None:
        conn = self.connect()
        has_table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_version'"
        ).fetchone()
        if has_table is None:
            current = 0
        else:
            row = conn.execute(
                "SELECT version FROM schema_version ORDER BY version DESC LIMIT 1"
            ).fetchone()
            current = row["version"] if row else 0
        if current < SCHEMA_VERSION:
            conn.executescript(_MIGRATION_V1)
            conn.execute(
                "INSERT OR REPLACE INTO schema_version(version) VALUES (?)",
                (SCHEMA_VERSION,),
            )
            conn.commit()

    # ------------------------------------------------------------------ sessions

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        """A transactional collection session; commits on success, rolls back on error.

        Reentrant: nested sessions share the outer connection and only the
        outermost session commits/rolls back, so a collection session can wrap
        many writes atomically.
        """
        conn = self.connect()
        self._session_depth += 1
        try:
            yield conn
            if self._session_depth == 1:
                conn.commit()
        except Exception:
            if self._session_depth == 1:
                conn.rollback()
            raise
        finally:
            self._session_depth -= 1

    # ------------------------------------------------------------------ writes

    def create_run(
        self,
        run_id: str,
        module_id: str,
        module_version: str,
        started_at: str,
        completed_at: str,
        execution_status: str,
        *,
        host_id: str | None = None,
        permission_context: dict[str, Any] | None = None,
        configuration: dict[str, Any] | None = None,
        collection_gaps: list[dict[str, Any]] | None = None,
        errors: list[str] | None = None,
        statistics: dict[str, Any] | None = None,
    ) -> None:
        with self.session() as conn:
            conn.execute(
                """
                INSERT INTO module_runs
                (run_id, module_id, module_version, host_id, started_at, completed_at,
                 execution_status, permission_context, configuration, collection_gaps,
                 errors, statistics)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    module_id,
                    module_version,
                    host_id,
                    started_at,
                    completed_at,
                    execution_status,
                    _json(permission_context),
                    _json(configuration),
                    _json(collection_gaps),
                    _json(errors),
                    _json(statistics),
                ),
            )

    def add_observation(
        self,
        observation_id: str,
        module_id: str,
        source: str,
        timestamp: str,
        object_type: str,
        object_identifier: str,
        attributes: dict[str, Any] | None = None,
        evidence_reference: str | None = None,
        run_id: str | None = None,
    ) -> None:
        with self.session() as conn:
            conn.execute(
                """
                INSERT INTO observations
                (observation_id, module_id, source, timestamp, object_type,
                 object_identifier, attributes, evidence_reference, run_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    observation_id,
                    module_id,
                    source,
                    timestamp,
                    object_type,
                    object_identifier,
                    _json(attributes),
                    evidence_reference,
                    run_id,
                ),
            )

    def add_event(
        self,
        event_id: str,
        timestamp: str,
        event_type: str,
        event_source: str,
        run_id: str | None = None,
        process_identity: dict[str, Any] | None = None,
        user_identity: dict[str, Any] | None = None,
        object_identity: dict[str, Any] | None = None,
        raw_evidence_reference: str | None = None,
    ) -> None:
        with self.session() as conn:
            conn.execute(
                """
                INSERT INTO events
                (event_id, timestamp, event_type, process_identity, user_identity,
                 object_identity, event_source, raw_evidence_reference, run_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    timestamp,
                    event_type,
                    _json(process_identity),
                    _json(user_identity),
                    _json(object_identity),
                    event_source,
                    raw_evidence_reference,
                    run_id,
                ),
            )

    def add_finding(
        self,
        finding_id: str,
        rule_id: str,
        module_id: str,
        title: str,
        description: str,
        severity: str,
        confidence: str,
        first_seen: str,
        *,
        status: str = "new",
        last_seen: str | None = None,
        related_observations: list[str] | None = None,
        evidence_references: list[str] | None = None,
        explanation: str = "",
        recommended_actions: list[str] | None = None,
        references: list[str] | None = None,
    ) -> None:
        with self.session() as conn:
            conn.execute(
                """
                INSERT INTO findings
                (finding_id, rule_id, module_id, title, description, severity,
                 confidence, status, first_seen, last_seen, related_observations,
                 evidence_references, explanation, recommended_actions, "references")
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    rule_id,
                    module_id,
                    title,
                    description,
                    severity,
                    confidence,
                    status,
                    first_seen,
                    last_seen,
                    _json(related_observations),
                    _json(evidence_references),
                    explanation,
                    _json(recommended_actions),
                    _json(references),
                ),
            )

    def add_evidence(
        self,
        evidence_id: str,
        source: str,
        original_path: str,
        collected_path: str,
        sha256: str,
        size: int,
        collected_at: str,
        collection_method: str,
        tool_version: str,
        metadata: dict[str, Any] | None = None,
        integrity_status: str = "unverified",
    ) -> None:
        with self.session() as conn:
            conn.execute(
                """
                INSERT INTO evidence
                (evidence_id, source, original_path, collected_path, sha256, size,
                 collected_at, collection_method, tool_version, metadata, integrity_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    source,
                    original_path,
                    collected_path,
                    sha256,
                    size,
                    collected_at,
                    collection_method,
                    tool_version,
                    _json(metadata),
                    integrity_status,
                ),
            )

    def add_ioc(
        self,
        ioc_id: str,
        indicator_type: str,
        indicator_value: str,
        source: str,
        confidence: str,
        first_seen: str,
        *,
        last_seen: str | None = None,
        expiration: str | None = None,
        tags: list[str] | None = None,
    ) -> None:
        with self.session() as conn:
            conn.execute(
                """
                INSERT INTO iocs
                (ioc_id, indicator_type, indicator_value, source, confidence,
                 first_seen, last_seen, expiration, tags)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ioc_id,
                    indicator_type,
                    indicator_value,
                    source,
                    confidence,
                    first_seen,
                    last_seen,
                    expiration,
                    _json(tags),
                ),
            )

    # ------------------------------------------------------------------ reads

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        conn = self.connect()
        row = conn.execute(
            "SELECT * FROM module_runs WHERE run_id = ?", (run_id,)
        ).fetchone()
        return _row_to_dict(row) if row else None

    def list_observations(self, run_id: str | None = None) -> list[dict[str, Any]]:
        conn = self.connect()
        if run_id is not None:
            rows = conn.execute(
                "SELECT * FROM observations WHERE run_id = ? ORDER BY timestamp",
                (run_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM observations ORDER BY timestamp"
            ).fetchall()
        return [_row_to_dict(r) for r in rows]

    # ------------------------------------------------------------------ integrity / retention / backup

    def integrity_check(self) -> dict[str, Any]:
        conn = self.connect()
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        fk = conn.execute("PRAGMA foreign_key_check").fetchall()
        return {
            "integrity": integrity,
            "foreign_key_violations": [dict(r) for r in fk],
            "ok": integrity == "ok" and not fk,
        }

    def apply_retention(self, keep_days: int) -> int:
        """Delete module_runs older than ``keep_days`` and cascade. Returns deleted run count."""
        cutoff = (datetime.now(UTC) - timedelta(days=keep_days)).isoformat()
        with self.session() as conn:
            cur = conn.execute(
                "DELETE FROM module_runs WHERE completed_at < ?", (cutoff,)
            )
            return cur.rowcount

    def backup(self, dest: str | Path) -> None:
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        self.connect()
        backup = sqlite3.connect(str(dest))
        try:
            self._conn.backup(backup)
        finally:
            backup.close()

    def export_json(self, dest: str | Path) -> None:
        """Export every table to a JSON file (for investigation export references)."""
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        conn = self.connect()
        data: dict[str, list[dict[str, Any]]] = {}
        for table in (
            "module_runs",
            "observations",
            "events",
            "findings",
            "evidence",
            "iocs",
        ):
            rows = conn.execute(f"SELECT * FROM {table}").fetchall()
            data[table] = [_row_to_dict(r) for r in rows]
        dest.write_text(json.dumps(data, default=str, indent=2), encoding="utf-8")


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    # sqlite3.Row iterates over VALUES, not keys — row.keys() is required here.
    # SIM118/PERF102 assume a dict; sqlite3.Row is not one.
    return {k: row[k] for k in row.keys()}  # noqa: SIM118
