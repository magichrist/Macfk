"""Security tests for database integrity (threat model #5: corrupted database files).

Verifies that SQLite integrity checks and foreign-key enforcement detect a
corrupted or inconsistent store, and that WAL mode is used. No live Mac
dependency.
"""

import sqlite3
from pathlib import Path

import pytest

from core.storage.database import Database


def _write_corrupt_db(path: Path) -> None:
    """Write garbage bytes over a previously valid SQLite file."""
    path.write_bytes(b"this is not a sqlite database" * 500)


def test_integrity_check_ok_on_healthy_db(tmp_path: Path) -> None:
    db_path = tmp_path / "healthy.db"
    db = Database(db_path)
    with db.session() as conn:
        conn.execute(
            "INSERT INTO module_runs (run_id, module_id, module_version, started_at, "
            "completed_at, execution_status) VALUES (?, ?, ?, ?, ?, ?)",
            (
                "run-1",
                "example_mod",
                "1.0.0",
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:01:00Z",
                "SUCCESS",
            ),
        )
    report = db.integrity_check()
    assert report["ok"] is True
    assert report["integrity"] == "ok"
    assert report["foreign_key_violations"] == []
    db.close()


def test_integrity_check_detects_corrupted_file(tmp_path: Path) -> None:
    db_path = tmp_path / "corrupt.db"
    db = Database(db_path)
    db.close()  # create a valid SQLite file
    _write_corrupt_db(db_path)

    # Re-opening the corrupted file fails: it is not a valid database.
    corrupted = Database(db_path)
    with pytest.raises(sqlite3.DatabaseError):
        corrupted.connect()


def test_foreign_key_violation_is_reported(tmp_path: Path) -> None:
    db_path = tmp_path / "fk.db"
    db = Database(db_path)
    conn = db.connect()
    # Temporarily relax FK enforcement so the violating row can be written,
    # then let integrity_check's foreign_key_check surface the inconsistency.
    conn.execute("PRAGMA foreign_keys=OFF")
    conn.execute(
        "INSERT INTO observations "
        "(observation_id, module_id, source, timestamp, object_type, object_identifier, run_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            "obs-1",
            "example_mod",
            "ps",
            "2026-01-01T00:00:00Z",
            "process",
            "1",
            "no-such-run",
        ),
    )
    report = db.integrity_check()
    assert report["ok"] is False
    assert len(report["foreign_key_violations"]) >= 1
    db.close()


def test_wal_journal_mode_enabled(tmp_path: Path) -> None:
    db_path = tmp_path / "wal.db"
    db = Database(db_path)
    conn = db.connect()
    mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    assert str(mode).lower() == "wal"
    fk = conn.execute("PRAGMA foreign_keys").fetchone()[0]
    assert fk == 1
    db.close()
