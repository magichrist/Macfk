"""Tests for SQLite storage (T-01-06)."""

import json
import sqlite3
import uuid
from datetime import UTC

import pytest

from core.storage.database import Database


def _fresh_db(tmp_path) -> Database:
    return Database(tmp_path / f"test-{uuid.uuid4().hex}.db")


def test_connect_enables_wal_and_foreign_keys(tmp_path) -> None:
    db = _fresh_db(tmp_path)
    conn = db.connect()
    journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
    fk = conn.execute("PRAGMA foreign_keys").fetchone()[0]
    assert journal == "wal"
    assert fk == 1
    db.close()


def test_migrate_creates_all_tables(tmp_path) -> None:
    db = _fresh_db(tmp_path)
    db.connect()
    tables = {
        r["name"]
        for r in db.connect()
        .execute("SELECT name FROM sqlite_master WHERE type='table'")
        .fetchall()
    }
    for expected in (
        "schema_version",
        "module_runs",
        "observations",
        "events",
        "findings",
        "evidence",
        "iocs",
    ):
        assert expected in tables, f"missing table {expected}"
    db.close()


def test_schema_version_recorded(tmp_path) -> None:
    from core.storage.database import SCHEMA_VERSION

    db = _fresh_db(tmp_path)
    db.connect()
    version = (
        db.connect().execute("SELECT version FROM schema_version").fetchone()["version"]
    )
    assert version == SCHEMA_VERSION
    db.close()


def test_create_and_retrieve_run(tmp_path) -> None:
    db = _fresh_db(tmp_path)
    run_id = uuid.uuid4().hex
    with db.session():
        db.create_run(
            run_id=run_id,
            module_id="mod",
            module_version="1.0.0",
            started_at="2026-01-01T00:00:00+00:00",
            completed_at="2026-01-01T00:01:00+00:00",
            execution_status="SUCCESS",
            permission_context={"root": False},
            errors=["err1"],
        )
    run = db.get_run(run_id)
    assert run is not None
    assert run["module_id"] == "mod"
    assert run["execution_status"] == "SUCCESS"
    assert json.loads(run["permission_context"]) == {"root": False}
    assert json.loads(run["errors"]) == ["err1"]


def test_add_observation_linked_to_run(tmp_path) -> None:
    db = _fresh_db(tmp_path)
    run_id = uuid.uuid4().hex
    obs_id = uuid.uuid4().hex
    with db.session():
        db.create_run(
            run_id=run_id,
            module_id="mod",
            module_version="1.0.0",
            started_at="2026-01-01T00:00:00+00:00",
            completed_at="2026-01-01T00:01:00+00:00",
            execution_status="SUCCESS",
        )
        db.add_observation(
            observation_id=obs_id,
            module_id="mod",
            source="ps",
            timestamp="2026-01-01T00:00:30+00:00",
            object_type="process",
            object_identifier="123",
            attributes={"name": "x"},
            run_id=run_id,
        )
    obs = db.list_observations(run_id=run_id)
    assert len(obs) == 1
    assert obs[0]["observation_id"] == obs_id
    assert json.loads(obs[0]["attributes"]) == {"name": "x"}


def test_foreign_key_enforced(tmp_path) -> None:
    db = _fresh_db(tmp_path)
    with db.session():
        db.create_run(
            run_id="valid-run",
            module_id="mod",
            module_version="1.0.0",
            started_at="2026-01-01T00:00:00+00:00",
            completed_at="2026-01-01T00:01:00+00:00",
            execution_status="SUCCESS",
        )
    # Observation referencing a nonexistent run must be rejected.
    with pytest.raises(sqlite3.IntegrityError), db.session():
        db.add_observation(
            observation_id="obs",
            module_id="mod",
            source="ps",
            timestamp="2026-01-01T00:00:30+00:00",
            object_type="process",
            object_identifier="123",
            run_id="does-not-exist",
        )


def test_session_rolls_back_on_error(tmp_path) -> None:
    db = _fresh_db(tmp_path)
    run_id = uuid.uuid4().hex
    try:
        with db.session():
            db.create_run(
                run_id=run_id,
                module_id="mod",
                module_version="1.0.0",
                started_at="2026-01-01T00:00:00+00:00",
                completed_at="2026-01-01T00:01:00+00:00",
                execution_status="SUCCESS",
            )
            raise RuntimeError("boom")
    except RuntimeError:
        pass
    assert db.get_run(run_id) is None  # rolled back


def test_integrity_check_ok(tmp_path) -> None:
    db = _fresh_db(tmp_path)
    db.connect()
    report = db.integrity_check()
    assert report["ok"] is True
    assert report["integrity"] == "ok"
    assert report["foreign_key_violations"] == []
    db.close()


def test_backup_creates_file(tmp_path) -> None:
    db = _fresh_db(tmp_path)
    run_id = uuid.uuid4().hex
    with db.session():
        db.create_run(
            run_id=run_id,
            module_id="mod",
            module_version="1.0.0",
            started_at="2026-01-01T00:00:00+00:00",
            completed_at="2026-01-01T00:01:00+00:00",
            execution_status="SUCCESS",
        )
    dest = tmp_path / "backup.db"
    db.backup(dest)
    assert dest.exists()
    db.close()
    # Backup is a valid SQLite DB with the run.
    backup = Database(dest)
    assert backup.get_run(run_id) is not None
    backup.close()


def test_export_json(tmp_path) -> None:
    db = _fresh_db(tmp_path)
    with db.session():
        db.create_run(
            run_id="run-1",
            module_id="mod",
            module_version="1.0.0",
            started_at="2026-01-01T00:00:00+00:00",
            completed_at="2026-01-01T00:01:00+00:00",
            execution_status="SUCCESS",
        )
    dest = tmp_path / "export.json"
    db.export_json(dest)
    data = json.loads(dest.read_text())
    assert "module_runs" in data
    assert len(data["module_runs"]) == 1
    assert data["module_runs"][0]["run_id"] == "run-1"


def test_apply_retention_deletes_old_runs(tmp_path) -> None:
    db = _fresh_db(tmp_path)
    with db.session():
        db.create_run(
            run_id="old",
            module_id="mod",
            module_version="1.0.0",
            started_at="2020-01-01T00:00:00+00:00",
            completed_at="2020-01-01T00:01:00+00:00",
            execution_status="SUCCESS",
        )
        from datetime import datetime, timedelta

        recent = (datetime.now(UTC) - timedelta(days=1)).isoformat()
        db.create_run(
            run_id="new",
            module_id="mod",
            module_version="1.0.0",
            started_at=recent,
            completed_at=recent,
            execution_status="SUCCESS",
        )
    deleted = db.apply_retention(keep_days=30)
    assert deleted == 1
    assert db.get_run("old") is None
    assert db.get_run("new") is not None


def test_migrate_idempotent_preserves_data(tmp_path) -> None:
    db = _fresh_db(tmp_path)
    run_id = uuid.uuid4().hex
    with db.session():
        db.create_run(
            run_id=run_id,
            module_id="mod",
            module_version="1.0.0",
            started_at="2026-01-01T00:00:00+00:00",
            completed_at="2026-01-01T00:01:00+00:00",
            execution_status="SUCCESS",
        )
    # Re-running migrate must be a no-op and keep data.
    db.migrate()
    assert db.get_run(run_id) is not None
    db.close()
