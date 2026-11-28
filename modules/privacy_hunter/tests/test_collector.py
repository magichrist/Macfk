"""Tests for PrivacyHunter collectors. Synthetic fixtures only."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

from privacy_hunter import collector
from privacy_hunter.collector import (
    collect_all,
    collect_app_identity,
    collect_tcc_entries,
    discover_applications,
    parse_codesign_output,
    read_plist_bundle_id,
)
from privacy_hunter.models import TCCEntry

from core.execution.subprocess_runner import SubprocessResult

FIXTURES = Path(__file__).parent / "fixtures"


def _run(coro):
    return asyncio.run(coro)


# ------------------------------------------------------------------ parsing


def test_parse_codesign_output_apple_signed():
    text = (FIXTURES / "codesign_apple.txt").read_text(encoding="utf-8")
    parsed = parse_codesign_output(text)
    assert parsed["signed"] is True
    assert parsed["ad_hoc"] is False
    assert parsed["team_id"] == "TEAMAPPLE"
    assert parsed["is_apple"] is True
    assert "Apple Mac OS Application Signing" in parsed["authorities"]


def test_parse_codesign_output_unsigned():
    text = (FIXTURES / "codesign_unsigned.txt").read_text(encoding="utf-8")
    parsed = parse_codesign_output(text)
    assert parsed["signed"] is False
    assert parsed["ad_hoc"] is False
    assert parsed["team_id"] is None
    assert parsed["is_apple"] is False


def test_parse_codesign_output_ad_hoc():
    text = (FIXTURES / "codesign_adhoc.txt").read_text(encoding="utf-8")
    parsed = parse_codesign_output(text)
    assert parsed["signed"] is False
    assert parsed["ad_hoc"] is True
    assert parsed["team_id"] is None


def test_parse_codesign_output_team_signed():
    text = (FIXTURES / "codesign_team.txt").read_text(encoding="utf-8")
    parsed = parse_codesign_output(text)
    assert parsed["signed"] is True
    assert parsed["ad_hoc"] is False
    assert parsed["team_id"] == "ABCD12345"
    assert parsed["is_apple"] is False


# ------------------------------------------------------------------ plist / discovery


def test_read_plist_bundle_id():
    assert read_plist_bundle_id(FIXTURES / "Info.plist") == "com.example.testapp"


def test_read_plist_malformed_returns_none():
    assert read_plist_bundle_id(FIXTURES / "malformed.plist") is None


def test_discover_applications(tmp_path, monkeypatch):
    app_dir = tmp_path / "Applications"
    (app_dir / "One.app").mkdir(parents=True)
    (app_dir / "Two.app").mkdir(parents=True)
    (app_dir / "NotAnApp.txt").write_text("ignore")
    (tmp_path / "Library").mkdir()
    monkeypatch.setattr(collector, "_APPLICATION_DIRS", [app_dir])
    apps = discover_applications()
    assert len(apps) == 2
    assert all(p.suffix == ".app" for p in apps)


# ------------------------------------------------------------------ TCC database


def _make_tcc_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "CREATE TABLE access ("
            "client TEXT, client_type INTEGER, auth_value INTEGER, "
            "policy_id TEXT, indate INTEGER, modification_time INTEGER)"
        )
        conn.executemany(
            "INSERT INTO access VALUES (?,?,?,?,?,?)",
            [
                ("com.example.good", 0, 2, "kTCCServiceAccessibility", 1000, 1000),
                ("com.example.bad", 0, 0, "kTCCServiceFullDiskAccess", 1000, 1000),
                ("/usr/bin/ssh", 1, 2, "kTCCServiceScreenCapture", 1000, 1000),
                ("com.example.unknown", 0, 3, "kTCCServiceLocation", 1000, 1000),
            ],
        )
        conn.commit()
    finally:
        conn.close()


def test_collect_tcc_entries_happy_path(tmp_path, monkeypatch):
    db_path = tmp_path / "TCC.db"
    _make_tcc_db(db_path)
    monkeypatch.setattr(collector, "_TCC_DB_PATHS", [db_path])
    entries, errors = _run(collect_tcc_entries())
    assert errors == []
    assert {e.purpose for e in entries} == {
        "Accessibility",
        "Full Disk Access",
        "Screen Recording",
        "Location",
    }
    by_purpose = {e.purpose: e for e in entries}
    assert by_purpose["Accessibility"].granted is True
    assert by_purpose["Accessibility"].bundle_id == "com.example.good"
    assert by_purpose["Full Disk Access"].granted is False
    assert by_purpose["Full Disk Access"].auth_value == 0
    assert by_purpose["Screen Recording"].bundle_id == "/usr/bin/ssh"


def test_collect_tcc_entries_missing_database(monkeypatch):
    monkeypatch.setattr(collector, "_TCC_DB_PATHS", [Path("/nonexistent/TCC.db")])
    entries, errors = _run(collect_tcc_entries())
    assert entries == []
    assert errors and any("not found" in e for e in errors)


def test_collect_tcc_entries_malformed_table(tmp_path, monkeypatch):
    db_path = tmp_path / "TCC.db"
    _make_tcc_db(db_path)
    # Drop the access table so a read fails gracefully.
    conn = sqlite3.connect(db_path)
    conn.execute("DROP TABLE access")
    conn.commit()
    conn.close()
    monkeypatch.setattr(collector, "_TCC_DB_PATHS", [db_path])
    entries, errors = _run(collect_tcc_entries())
    assert entries == []
    assert errors and any("cannot read" in e for e in errors)


# ------------------------------------------------------------------ app identity


class FakeExecutor:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    async def __call__(self, command, timeout=30.0, **kwargs):
        self.calls.append(list(command))
        return self.handler(command)


def _unsigned_handler(command):
    path = str(command[-1])
    if "unsigned" in path.lower():
        text = (FIXTURES / "codesign_unsigned.txt").read_text(encoding="utf-8")
        return SubprocessResult(
            command=command,
            exit_code=1,
            stdout="",
            stderr=text,
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
            error=None,
        )
    text = (FIXTURES / "codesign_apple.txt").read_text(encoding="utf-8")
    return SubprocessResult(
        command=command,
        exit_code=0,
        stdout="",
        stderr=text,
        timed_out=False,
        output_truncated=False,
        duration_seconds=0.0,
        error=None,
    )


def _team_handler(command):
    text = (FIXTURES / "codesign_team.txt").read_text(encoding="utf-8")
    return SubprocessResult(
        command=command,
        exit_code=0,
        stdout="",
        stderr=text,
        timed_out=False,
        output_truncated=False,
        duration_seconds=0.0,
        error=None,
    )


def test_collect_app_identity_unsigned(tmp_path, monkeypatch):
    app = tmp_path / "UnsignedApp.app"
    (app / "Contents" / "MacOS").mkdir(parents=True)
    (app / "Contents" / "Info.plist").write_bytes(
        (FIXTURES / "Info.plist").read_bytes()
    )
    executor = FakeExecutor(_unsigned_handler)
    identity = _run(collect_app_identity(app, executor))
    assert identity.bundle_id == "com.example.testapp"
    assert identity.signed is False
    assert identity.team_id is None
    assert executor.calls and executor.calls[0][0] == "/usr/bin/codesign"


def test_collect_app_identity_apple_signed(tmp_path, monkeypatch):
    app = tmp_path / "AppleApp.app"
    (app / "Contents" / "MacOS").mkdir(parents=True)
    executor = FakeExecutor(_unsigned_handler)  # path contains "apple"
    identity = _run(collect_app_identity(app, executor))
    assert identity.signed is True
    assert identity.is_apple is True
    assert identity.team_id == "TEAMAPPLE"


def test_collect_app_identity_team_signed(tmp_path, monkeypatch):
    app = tmp_path / "ThirdPartyApp.app"
    (app / "Contents" / "MacOS").mkdir(parents=True)
    executor = FakeExecutor(_team_handler)
    identity = _run(collect_app_identity(app, executor))
    assert identity.signed is True
    assert identity.team_id == "ABCD12345"
    assert identity.is_apple is False


# ------------------------------------------------------------------ aggregate


def test_collect_all_missing_database_produces_gap(tmp_path, monkeypatch):
    monkeypatch.setattr(collector, "_TCC_DB_PATHS", [Path("/nonexistent/TCC.db")])
    monkeypatch.setattr(collector, "discover_applications", list)
    outcome = _run(collect_all())
    assert outcome.entries == []
    assert outcome.errors
    assert outcome.gaps
    assert outcome.gaps[0].resource == "tcc_database"
    assert outcome.gaps[0].required_permission == "full_disk_access"


def test_collect_all_happy_path(tmp_path, monkeypatch):
    db_path = tmp_path / "TCC.db"
    _make_tcc_db(db_path)
    monkeypatch.setattr(collector, "_TCC_DB_PATHS", [db_path])
    monkeypatch.setattr(collector, "discover_applications", list)
    outcome = _run(collect_all())
    assert len(outcome.entries) == 4
    assert outcome.db_path == str(db_path)
    assert isinstance(outcome.entries[0], TCCEntry)
