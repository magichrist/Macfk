"""Tests for ProcHunter collectors. Synthetic fixtures only."""

from __future__ import annotations

import asyncio
import pwd
from pathlib import Path

from proc_hunter import collector
from proc_hunter.collector import _safe_cache_key, collect
from proc_hunter.models import ProcessOutcome

from core.execution.subprocess_runner import SubprocessResult

FIXTURES = Path(__file__).parent / "fixtures"


def _run(coro):
    return asyncio.run(coro)


# ------------------------------------------------------------------ ps parsing


def test_parse_ps_line_valid():
    parsed = collector._parse_ps_line(
        "123 1 501 20 Example 3600 2.5 102400 /Applications/Example.app/Contents/MacOS/Example --flag"
    )
    assert parsed is not None
    assert parsed["pid"] == 123
    assert parsed["ppid"] == 1
    assert parsed["uid"] == 501
    assert parsed["gid"] == 20
    assert parsed["name"] == "Example"
    assert parsed["path"] == "/Applications/Example.app/Contents/MacOS/Example"
    assert parsed["args"] == ["--flag"]
    assert parsed["start_time"] is not None
    assert parsed["cpu_percent"] == 2.5
    assert parsed["mem_bytes"] == 102400


def test_parse_ps_line_args_with_spaces():
    parsed = collector._parse_ps_line(
        "789 1 0 0 root-tool 3600 1.0 102400 /Users/alice/bin/root-tool --daemon --verbose"
    )
    assert parsed["args"] == ["--daemon", "--verbose"]


def test_parse_ps_line_no_args():
    parsed = collector._parse_ps_line("1 0 0 0 launchd 86400 0.1 20480 /sbin/launchd")
    assert parsed["args"] == []
    assert parsed["path"] == "/sbin/launchd"


def test_parse_ps_line_short_or_bad():
    assert collector._parse_ps_line("1 0 0 0 launchd") is None
    assert collector._parse_ps_line("not-a-number 0 0 0 x 1 0.1 0 /bin/x") is None
    assert collector._parse_ps_line("") is None


# ------------------------------------------------------------------ user/group resolution


def test_resolve_user_and_group():
    assert collector._resolve_user(0) == "root"
    assert collector._resolve_group(0) == "wheel"
    assert collector._resolve_user(99999999) == "99999999"
    assert collector._resolve_group(99999999) == "99999999"


# ------------------------------------------------------------------ safe cache key


def test_safe_cache_key():
    assert _safe_cache_key("/usr/bin/python3") == "__usr__bin__python3"
    assert _safe_cache_key("/tmp/evil.app/Contents/MacOS/evil") == (
        "__tmp__evil.app__Contents__MacOS__evil"
    )


# ------------------------------------------------------------------ full fixture-driven collection


def test_collect_with_fixtures():
    outcome = _run(
        collect(
            {},
            {
                "fixture_dir": FIXTURES,
                "timeout_seconds": 5.0,
            },
        )
    )
    assert isinstance(outcome, ProcessOutcome)
    assert outcome.errors == [], outcome.errors

    by_pid = {proc.pid: proc for proc in outcome.processes}
    assert set(by_pid) == {1, 123, 456, 789, 321, 555}

    launchd = by_pid[1]
    assert launchd.ppid == 0
    assert launchd.uid == 0
    assert launchd.user == "root"
    assert launchd.path == "/sbin/launchd"
    assert launchd.start_time is not None

    example = by_pid[123]
    assert example.ppid == 1  # parent resolution done at normalization
    assert example.path == "/Applications/Example.app/Contents/MacOS/Example"
    assert example.uid == 501
    assert example.user == pwd.getpwuid(501).pw_name

    evil = by_pid[456]
    assert evil.path == "/tmp/evil.app/Contents/MacOS/evil"
    assert evil.args == []

    gone = by_pid[555]
    assert gone.path == "/usr/bin/gone"
    assert (
        outcome.executables["/usr/bin/gone"].exists is False
    )  # listed in missing_executables.txt

    # Executable index + code signing per unique executable.
    assert set(outcome.executables) == {
        "/sbin/launchd",
        "/Applications/Example.app/Contents/MacOS/Example",
        "/tmp/evil.app/Contents/MacOS/evil",
        "/Users/alice/bin/root-tool",
        "/usr/bin/python3",
        "/usr/bin/gone",
    }
    assert outcome.code_signing["/sbin/launchd"].signer == "apple"
    assert outcome.code_signing["/sbin/launchd"].notarized is True
    assert outcome.code_signing["/tmp/evil.app/Contents/MacOS/evil"].signed is False
    assert (
        outcome.code_signing["/tmp/evil.app/Contents/MacOS/evil"].status == "unsigned"
    )
    assert (
        outcome.code_signing["/Applications/Example.app/Contents/MacOS/Example"].signer
        == "developer_id"
    )
    assert outcome.code_signing["/usr/bin/gone"].signer is None


# ------------------------------------------------------------------ missing tool / timeout never crash collection


def test_collect_missing_tool_records_errors(monkeypatch):
    def fake_run(command, *, timeout=30.0, max_output=1_048_576, capture_version=False):
        return SubprocessResult(
            command=list(command),
            exit_code=None,
            stdout="",
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
            error=f"executable not found: {command[0]}",
            version=None,
        )

    monkeypatch.setattr(collector, "run_command", fake_run)
    outcome = _run(collect({}, {"timeout_seconds": 5.0}))
    assert isinstance(outcome, ProcessOutcome)
    assert outcome.errors, "missing tools must be recorded as errors"
    assert any("ps" in e for e in outcome.errors)


def test_collect_timeout_records_error(monkeypatch):
    def fake_run(command, *, timeout=30.0, max_output=1_048_576, capture_version=False):
        return SubprocessResult(
            command=list(command),
            exit_code=None,
            stdout="",
            stderr="",
            timed_out=True,
            output_truncated=False,
            duration_seconds=timeout,
            error=None,
            version=None,
        )

    monkeypatch.setattr(collector, "run_command", fake_run)
    outcome = _run(collect({}, {"timeout_seconds": 0.1}))
    assert isinstance(outcome, ProcessOutcome)
    assert any("ps" in e for e in outcome.errors)
