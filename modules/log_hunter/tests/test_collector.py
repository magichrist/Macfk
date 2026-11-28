"""Tests for LogHunter collectors.

Synthetic fixtures only; nothing depends on the developer's live Mac.
"""

import asyncio
import sys
from pathlib import Path

import pytest

from modules.log_hunter.collector import (
    _build_log_show_command,
    collect_logs,
    filter_records,
    parse_log_line,
)
from modules.log_hunter.models import LogHunterOutcome, LogRecord

FIXTURES = Path(__file__).parent / "fixtures"


def _run(coro):
    return asyncio.run(coro)


# --------------------------------------------------------------------------- pure parsers / filters


def test_parse_log_line_valid() -> None:
    line = (
        '{"timestamp": "2026-01-01T10:00:00+00:00", "process": "sudo", '
        '"pid": 100, "process_start_time": "2026-01-01T09:00:00+00:00", '
        '"subsystem": "com.apple.sudo", "category": "auth", "event_type": "sudo", '
        '"message": "user alice ran /usr/bin/su", "user": "alice", "uid": 501}'
    )
    record = parse_log_line(line)
    assert record is not None
    assert record.process == "sudo"
    assert record.pid == 100
    assert record.process_start_time == "2026-01-01T09:00:00+00:00"
    assert record.event_type == "sudo"
    assert record.uid == 501


def test_parse_log_line_raw_fallback() -> None:
    record = parse_log_line("this is a raw non-json log line")
    assert record is not None
    assert record.event_type == "log_entry"
    assert record.message == "this is a raw non-json log line"


def test_parse_log_line_blank() -> None:
    assert parse_log_line("") is None
    assert parse_log_line("   ") is None


def test_filter_records_time_range() -> None:
    records = [
        LogRecord(
            timestamp="2026-01-01T10:00:00+00:00",
            process="a",
            event_type="log_entry",
            message="a",
        ),
        LogRecord(
            timestamp="2026-01-01T11:00:00+00:00",
            process="b",
            event_type="log_entry",
            message="b",
        ),
        LogRecord(
            timestamp="2026-01-01T12:00:00+00:00",
            process="c",
            event_type="log_entry",
            message="c",
        ),
    ]
    filtered, out = filter_records(
        records,
        start_time="2026-01-01T10:30:00+00:00",
        end_time="2026-01-01T11:30:00+00:00",
    )
    assert len(filtered) == 1
    assert filtered[0].process == "b"
    assert out == 2


def test_filter_records_process_and_subsystem() -> None:
    records = [
        LogRecord(
            timestamp="2026-01-01T10:00:00+00:00",
            process="sudo",
            subsystem="com.apple.sudo",
            event_type="sudo",
            message="m1",
        ),
        LogRecord(
            timestamp="2026-01-01T10:00:00+00:00",
            process="sshd",
            subsystem="com.apple.sshd",
            event_type="ssh",
            message="m2",
        ),
    ]
    filtered, out = filter_records(records, process="sudo")
    assert len(filtered) == 1
    assert filtered[0].process == "sudo"

    filtered, out = filter_records(records, subsystem="sshd")
    assert len(filtered) == 1
    assert filtered[0].process == "sshd"
    assert out == 1


def test_filter_records_event_types() -> None:
    records = [
        LogRecord(
            timestamp="2026-01-01T10:00:00+00:00", event_type="sudo", message="m1"
        ),
        LogRecord(
            timestamp="2026-01-01T10:00:00+00:00", event_type="crash", message="m2"
        ),
    ]
    filtered, _out = filter_records(records, event_types=["crash"])
    assert len(filtered) == 1
    assert filtered[0].event_type == "crash"


def test_filter_records_custom_predicate() -> None:
    records = [
        LogRecord(
            timestamp="2026-01-01T10:00:00+00:00",
            message="authentication failure for bob",
        ),
        LogRecord(
            timestamp="2026-01-01T10:00:00+00:00", message="user alice logged in"
        ),
    ]
    filtered, _out = filter_records(records, custom_predicate=r"bob")
    assert len(filtered) == 1
    assert "bob" in filtered[0].message


def test_filter_records_limit() -> None:
    records = [
        LogRecord(
            timestamp="2026-01-01T10:00:00+00:00",
            event_type="log_entry",
            message=f"msg {i}",
        )
        for i in range(5)
    ]
    filtered, out = filter_records(records, limit=2)
    assert len(filtered) == 2
    assert out == 3


# --------------------------------------------------------------------------- collect_logs with fixture


def test_collect_logs_fixture_parses_all_records() -> None:
    outcome = _run(collect_logs(fixture_dir=str(FIXTURES), limit=None))
    assert isinstance(outcome, LogHunterOutcome)
    # 15 JSON lines + 1 raw line = 16 records
    assert len(outcome.records) == 16, len(outcome.records)
    assert "fixture:unified_log.jsonl" in outcome.tools_used
    assert outcome.errors == []


def test_collect_logs_fixture_applies_filters() -> None:
    outcome = _run(
        collect_logs(
            fixture_dir=str(FIXTURES),
            process="opendirectoryd",
            event_types=["auth_failure"],
        )
    )
    assert all(
        r.process == "opendirectoryd" and r.event_type == "auth_failure"
        for r in outcome.records
    )
    assert len(outcome.records) == 6
    assert outcome.filtered_out == 16 - 6


def test_collect_logs_fixture_missing_file_gap() -> None:
    outcome = _run(collect_logs(fixture_dir="/nonexistent/dir"))
    assert outcome.records == []
    assert "unified_log_fixture" in outcome.gaps
    assert len(outcome.errors) >= 1


# --------------------------------------------------------------------------- live command building


def test_build_log_show_command_includes_predicate_and_timerange() -> None:
    cmd = _build_log_show_command(
        start_time="2026-01-01T10:00:00+00:00",
        end_time="2026-01-01T11:00:00+00:00",
        process="sudo",
        subsystem="com.apple.sudo",
        custom_predicate='message CONTAINS[c] "failure"',
        limit=50,
    )
    assert cmd[0] == "/usr/bin/log"
    assert "show" in cmd
    assert "--start" in cmd and "2026-01-01T10:00:00+00:00" in cmd
    assert "--predicate" in cmd
    pred_idx = cmd.index("--predicate")
    assert "sudo" in cmd[pred_idx + 1]
    assert "failure" in cmd[pred_idx + 1]


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
