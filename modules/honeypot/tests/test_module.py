"""End-to-end tests for the Honeypot module with synthetic watchers."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from core.contracts.enums import ModuleStatus
from core.execution.subprocess_runner import SubprocessResult
from modules.honeypot.module import Honeypot


def _line(operation: str, path: str, pid: int = 55, process: str = "cat") -> str:
    return f"12:00:00.123456  {operation:<16} F=4  {path:<28} {process}.{pid}"


def _executor(lines: list[str]):
    async def fake(cmd, on_line, stop):
        for line in lines:
            on_line(line)
        stop.set()
        return SubprocessResult(
            command=list(cmd),
            exit_code=0,
            stdout="",
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.1,
        )

    return fake


def _run(**options):
    # These synthetic tests inject a fs_usage-shaped executor.
    return asyncio.run(
        Honeypot().run(
            {"module_id": "honeypot", "module_version": "1.0.0"}, options
        )
    )


def test_missing_target_fails_with_usable_message() -> None:
    result = _run()
    assert result.status == ModuleStatus.FAILED
    assert any("needs a target path" in error for error in result.errors)


def test_missing_path_fails() -> None:
    result = _run(target_path="/definitely/not/here")
    assert result.status == ModuleStatus.FAILED
    assert any("does not exist" in error for error in result.errors)


def test_without_root_fails_with_sudo_guidance(monkeypatch) -> None:
    monkeypatch.setattr("os.geteuid", lambda: 501)
    result = _run(target_path="/etc/hosts")
    assert result.status == ModuleStatus.FAILED
    assert any("sudo" in error for error in result.errors)


def test_watch_produces_alarm_observations_and_findings(
    monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("os.geteuid", lambda: 0)
    alarm_log = tmp_path / "hp-macfk.log"
    lines = [
        _line("open", "/etc/hosts"),
        _line("write", "/etc/hosts", process="vi"),
        _line("open", "/etc/other", process="cat"),
    ]
    result = _run(
        target_path="/etc/hosts",
        executor=_executor(lines),
        watch={
            "alarm_log": str(alarm_log),
            "handle_signals": False,
            "exclude_processes": [],
        },
    )

    assert result.status == ModuleStatus.SUCCESS
    assert len(result.observations) == 2
    assert len(result.findings) == 2
    assert {finding.rule_id for finding in result.findings} == {"MAC-HONEY-FILE-ACCESS"}
    assert any(finding.severity.value == "HIGH" for finding in result.findings)
    rows = [json.loads(line) for line in alarm_log.read_text().splitlines()]
    assert len(rows) == 2
    assert all(row["target"] == "/etc/hosts" for row in rows)
    stats = result.statistics
    assert stats["watch_target"] == str(Path("/etc/hosts").resolve())
    assert stats["watch_mode"] == "file"
    assert stats["alarms_written"] == 2
    assert stats["watch_stop_reason"] == "signal"
    # Every finding cites an observation that actually exists.
    available = {o.observation_id for o in result.observations}
    assert all(
        set(f.related_observations) <= available for f in result.findings
    )


def test_quiet_session_is_success_with_honest_warning(
    monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("os.geteuid", lambda: 0)
    result = _run(
        target_path="/etc/hosts",
        executor=_executor([]),
        watch={
            "alarm_log": str(tmp_path / "hp.log"),
            "handle_signals": False,
        },
    )
    assert result.status == ModuleStatus.SUCCESS
    assert result.findings == []
    assert any("no access" in warning for warning in result.warnings)
    assert result.statistics["access_events"] == 0


def test_alarm_log_failure_is_reported(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr("os.geteuid", lambda: 0)
    result = _run(
        target_path="/etc/hosts",
        executor=_executor([_line("open", "/etc/hosts")]),
        watch={
            # A directory cannot be opened for appending, so the writer fails
            # during the watch (after the preflight directory check passes).
            "alarm_log": str(tmp_path),
            "handle_signals": False,
        },
    )
    assert result.status == ModuleStatus.FAILED
    assert any("could not open alarm log" in error for error in result.errors)


def test_custom_alarm_log_from_cli_style_option_is_used(
    monkeypatch, tmp_path: Path
) -> None:
    """The `-w` path is the alarm store; the /var/log default is not touched."""
    monkeypatch.setattr("os.geteuid", lambda: 0)
    alarm_log = tmp_path / "chosen.jsonl"
    result = _run(
        target_path="/etc/hosts",
        executor=_executor([_line("open", "/etc/hosts")]),
        watch={"alarm_log": str(alarm_log), "handle_signals": False},
    )
    assert result.status == ModuleStatus.SUCCESS
    assert result.statistics["alarm_log"] == str(alarm_log.resolve())
    assert alarm_log.is_file()
    assert len(alarm_log.read_text().splitlines()) == 1


def test_early_watcher_exit_reports_partial(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr("os.geteuid", lambda: 0)

    async def early(cmd, on_line, stop):
        return SubprocessResult(
            command=list(cmd),
            exit_code=0,
            stdout="",
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.02,
            exited_early=True,
        )

    result = _run(
        target_path="/etc/hosts",
        executor=early,
        watch={"alarm_log": str(tmp_path / "hp.log"), "handle_signals": False},
    )
    assert result.status == ModuleStatus.PARTIAL
    assert any("exited before the watch" in error for error in result.errors)
    assert any(gap.resource == "fs_usage" for gap in result.collection_gaps)
