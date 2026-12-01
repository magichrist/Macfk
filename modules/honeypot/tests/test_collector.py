"""Tests for the Honeypot watcher and alarm writer.

Synthetic fs_usage lines only; nothing depends on the developer's live Mac.
"""

from __future__ import annotations

import asyncio
import json
import sys

from core.execution.subprocess_runner import SubprocessResult
from modules.honeypot.collector import (
    AlarmWriter,
    _build_fs_usage_command,
    ensure_root,
    parse_fs_usage_line,
    stream_command_via_pty,
    watch,
)
from modules.honeypot.models import FileAccessEvent


def _result() -> SubprocessResult:
    return SubprocessResult(
        command=["/usr/bin/fs_usage"],
        exit_code=0,
        stdout="",
        stderr="",
        timed_out=False,
        output_truncated=False,
        duration_seconds=0.1,
    )


def _executor(lines: list[str], *, stop=None):
    async def fake(cmd, on_line, event):
        for line in lines:
            on_line(line)
        if stop is not None:
            event.set()
        return _result()

    return fake


def _line(operation: str, path: str, *, pid: int = 4242, fd: str = "F=9", process="cat") -> str:
    return (
        f"12:00:00.123456  {operation:<16} {fd:<8} {path:<28} {process}.{pid}"
    )


def test_build_command_uses_argument_array_and_filesys_mode() -> None:
    cmd = _build_fs_usage_command()
    assert cmd[0] == "/usr/bin/fs_usage"
    assert "-w" in cmd and "filesys" in cmd
    assert isinstance(cmd, list)


def test_parse_line_extracts_operation_fd_path_process() -> None:
    parsed = parse_fs_usage_line(_line("open", "/tmp/honey.txt"))
    assert parsed is not None
    assert parsed.native_timestamp == "12:00:00.123456"
    assert parsed.operation == "open"
    assert parsed.fd == "9"
    assert parsed.path == "/tmp/honey.txt"
    assert parsed.process == "cat"
    assert parsed.pid == 4242


def test_parse_line_ignores_noise() -> None:
    assert parse_fs_usage_line("") is None
    assert parse_fs_usage_line("fs_usage: must be run as root") is None


def test_alarm_writer_appends_json_lines(monkeypatch, tmp_path) -> None:
    log = tmp_path / "hp-macfk.log"
    writer = AlarmWriter(str(log))
    event = FileAccessEvent(
        timestamp="2026-12-01T12:00:00+00:00",
        native_timestamp="12:00:00.123456",
        operation="read",
        path="/tmp/honey.txt",
        process="cat",
        pid=4242,
        fd="9",
        detail="read F=9",
    )
    assert writer.write(event) is True
    assert writer.write(event) is True
    lines = log.read_text().splitlines()
    assert len(lines) == 2
    payload = json.loads(lines[0])
    assert payload["alarm"] == "honeypot_file_access"
    assert payload["target"] == "/tmp/honey.txt"
    assert payload["operation"] == "read"
    assert writer.written == 2
    assert writer.errors == []


def test_alarm_writer_reports_unwritable_path(tmp_path) -> None:
    writer = AlarmWriter(str(tmp_path / "missing" / "hp.log"))
    event = FileAccessEvent(
        timestamp="2026-12-01T12:00:00+00:00",
        operation="open",
        path="/tmp/honey.txt",
        detail="open",
    )
    assert writer.write(event) is False
    assert writer.errors


def test_watch_raises_alarm_for_matching_access(tmp_path) -> None:
    log = tmp_path / "hp.log"
    writer = AlarmWriter(str(log))
    stop = asyncio.Event()
    lines = [
        _line("open", "/tmp/honey.txt"),
        _line("read", "/tmp/other.txt", process="other"),
        _line("write", "/tmp/honey.txt", process="vi"),
    ]
    outcome = asyncio.run(
        watch(
            "/tmp/honey.txt",
            alarm_writer=writer,
            stop=stop,
            executor=_executor(lines),
        )
    )
    assert [e.operation for e in outcome.events] == ["open", "write"]
    assert outcome.alarms_written == 2
    assert len(log.read_text().splitlines()) == 2
    assert outcome.stop_reason == "stopped"
    assert outcome.tools_used == ["fs_usage"]


def test_watch_correlates_descriptor_reads_to_opened_path(tmp_path) -> None:
    writer = AlarmWriter(str(tmp_path / "hp.log"))
    stop = asyncio.Event()
    lines = [
        _line("open", "/tmp/honey.txt", pid=77, fd="F=12"),
        _line("read", "", pid=77, fd="F=12", process="cat"),  # no path on read
        _line("read", "", pid=99, fd="F=12", process="cat"),  # unknown FD/pid
    ]
    outcome = asyncio.run(
        watch(
            "/tmp/honey.txt",
            alarm_writer=writer,
            stop=stop,
            executor=_executor(lines),
        )
    )
    assert [e.operation for e in outcome.events] == ["open", "read"]
    # fs_usage prints a thread ID; it must never be presented as a PID.
    assert outcome.events[1].pid is None
    assert outcome.events[1].thread_id == 77


def test_watch_honours_max_events_and_exclusions(tmp_path) -> None:
    writer = AlarmWriter(str(tmp_path / "hp.log"))
    stop = asyncio.Event()
    lines = [
        _line("open", "/tmp/honey.txt", process="fs_usage"),  # excluded
        _line("open", "/tmp/honey.txt", process="cat"),
        _line("write", "/tmp/honey.txt", process="vi"),
    ]
    outcome = asyncio.run(
        watch(
            "/tmp/honey.txt",
            alarm_writer=writer,
            stop=stop,
            executor=_executor(lines),
            max_events=1,
            exclude_processes={"fs_usage"},
        )
    )
    assert len(outcome.events) == 1
    assert outcome.stop_reason == "max_events"


def test_watch_counts_unparseable_lines(tmp_path) -> None:
    writer = AlarmWriter(str(tmp_path / "hp.log"))
    outcome = asyncio.run(
        watch(
            "/tmp/honey.txt",
            alarm_writer=writer,
            stop=asyncio.Event(),
            executor=_executor(["garbage line", _line("open", "/tmp/honey.txt")]),
        )
    )
    assert outcome.unparsed_lines == 1
    assert any("could not be parsed" in w for w in outcome.warnings)


def test_watch_watch_directory_children(tmp_path) -> None:
    writer = AlarmWriter(str(tmp_path / "hp.log"))
    outcome = asyncio.run(
        watch(
            "/tmp/honey-dir",
            alarm_writer=writer,
            stop=asyncio.Event(),
            executor=_executor([_line("open", "/tmp/honey-dir/nested.txt")]),
        )
    )
    assert len(outcome.events) == 1


def test_root_check_matches_privileges(monkeypatch) -> None:
    monkeypatch.setattr("os.geteuid", lambda: 0)
    assert ensure_root() == (True, "")
    monkeypatch.setattr("os.geteuid", lambda: 501)
    ok, message = ensure_root()
    assert ok is False
    assert "sudo" in message


def test_alarm_writer_prepare_creates_empty_log(tmp_path) -> None:
    log = tmp_path / "alarms.jsonl"
    writer = AlarmWriter(str(log))
    writer.prepare()
    assert writer.errors == []
    assert log.is_file()
    assert log.read_text() == ""
    assert writer.written == 0


def test_alarm_writer_prepare_reports_bad_path(tmp_path) -> None:
    writer = AlarmWriter(str(tmp_path))
    writer.prepare()
    assert writer.errors


def test_root_message_names_custom_alarm_log(monkeypatch) -> None:
    monkeypatch.setattr("os.geteuid", lambda: 501)
    ok, message = ensure_root("/tmp/my-alarms.jsonl")
    assert ok is False
    assert "kernel tracing facility" in message
    assert "/var/log/hp-macfk.log" not in message
    assert "-w /tmp/my-alarms.jsonl" in message


def test_matches_clipped_fs_usage_paths(monkeypatch) -> None:
    from modules.honeypot.collector import _same_path

    target = "/Users/alitabeee/Desktop/Lab01.md"
    # fs_usage prints at most 28 bytes of a pathname.
    assert _same_path(".../Desktop/Lab01.md", target)
    assert _same_path("/Users/alitabeee/Desktop/La...", target)
    assert _same_path("ers/alitabeee/Desktop/Lab01.md", target)  # unmarked tail
    assert not _same_path("/tmp/other.txt", target)


def test_command_keeps_front_of_clipped_paths() -> None:
    assert "-F" in _build_fs_usage_command()


def test_early_watcher_exit_is_a_gap_not_silent_success(tmp_path) -> None:
    """A dead watcher must never be reported as a clean SUCCESS."""

    async def fake(cmd, on_line, stop):
        return SubprocessResult(
            command=list(cmd),
            exit_code=0,
            stdout="",
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.05,
            exited_early=True,
        )

    outcome = asyncio.run(
        watch(
            "/tmp/honey.txt",
            alarm_writer=AlarmWriter(str(tmp_path / "hp.log")),
            stop=asyncio.Event(),
            executor=fake,
        )
    )
    assert "fs_usage" in outcome.gaps
    assert outcome.stop_reason == "watcher_exited"
    assert any("exited before the watch was stopped" in e for e in outcome.errors)


def _streaming_fake(emit: bool):
    async def fake(cmd, *, on_line, stop, max_seconds):
        started = __import__("time").monotonic()
        while not stop.is_set() and __import__("time").monotonic() - started < 3:
            elapsed = __import__("time").monotonic() - started
            if emit and 0.5 < elapsed < 1.4:
                on_line(_line("open", "/tmp/honey.txt", process="cat"))
            await asyncio.sleep(0.05)
        stop.set()
        return SubprocessResult(
            command=list(cmd),
            exit_code=0,
            stdout="",
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=__import__("time").monotonic() - started,
        )

    return fake


def test_startup_probe_confirms_watcher_without_alarms(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(
        "modules.honeypot.collector.stream_command_via_pty",
        _streaming_fake(emit=True),
    )
    outcome = asyncio.run(
        watch(
            "/tmp/honey.txt",
            alarm_writer=AlarmWriter(str(tmp_path / "hp.log")),
            stop=asyncio.Event(),
            verify=True,  # executor is None -> the real-watcher path is tested
        )
    )
    assert "watcher_probe" not in outcome.gaps
    assert outcome.events == []
    assert outcome.alarms_written == 0


def test_startup_probe_failure_is_reported(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(
        "modules.honeypot.collector.stream_command_via_pty",
        _streaming_fake(emit=False),
    )
    outcome = asyncio.run(
        watch(
            "/tmp/honey.txt",
            alarm_writer=AlarmWriter(str(tmp_path / "hp.log")),
            stop=asyncio.Event(),
            verify=True,
        )
    )
    assert "watcher_probe" in outcome.gaps
    assert outcome.stop_reason == "probe_failed"
    assert any("controlled read" in error for error in outcome.errors)


def test_versioned_python_process_is_excluded() -> None:
    from modules.honeypot.collector import _process_excluded

    assert _process_excluded("python3.14", {"python3"})
    assert _process_excluded("macfk", {"macfk"})
    assert not _process_excluded("cat", {"python3", "macfk"})


def test_path_matching_uses_no_syscalls(monkeypatch) -> None:
    """A per-event resolve() would feed fs_usage and cause an alarm loop."""
    from pathlib import Path

    from modules.honeypot.collector import _same_path

    def forbidden(self):  # pragma: no cover - must never be called
        raise AssertionError("_same_path must not resolve paths")

    monkeypatch.setattr(Path, "resolve", forbidden)
    assert _same_path("/private/etc/hosts", "/etc/hosts", ("/private/etc/hosts",))
    assert _same_path("/Users/a/Desktop/La...", "/Users/a/Desktop/Lab01.md")


def test_identical_syscall_burst_is_deduplicated(tmp_path) -> None:
    writer = AlarmWriter(str(tmp_path / "hp.log"))
    lines = [_line("read", "/tmp/honey.txt", process="cat") for _ in range(8)]
    outcome = asyncio.run(
        watch(
            "/tmp/honey.txt",
            alarm_writer=writer,
            stop=asyncio.Event(),
            executor=_executor(lines),
            dedupe_seconds=1.0,
        )
    )
    assert len(outcome.events) == 1
    assert outcome.duplicates_suppressed == 7
    assert outcome.alarms_written == 1
    assert any("collapsed" in warning for warning in outcome.warnings)


def test_parent_directory_and_bare_filename_are_not_clipped_matches() -> None:
    from modules.honeypot.collector import _same_path

    target = "/Users/alitabeee/Desktop/Lab01.md"
    aliases = (target, "/private" + target)
    assert not _same_path("/Users/alitabeee/Desktop", target, aliases)
    assert not _same_path("Lab01.md", target, aliases)
    assert _same_path("/Users/alitabeee/Desktop/La...", target, aliases)


def test_defaults_exclude_desktop_background_services() -> None:
    from modules.honeypot.collector import DEFAULT_EXCLUDED_PROCESSES, _process_excluded

    for process in ("Finder", "mds_stores", "mdworker_shared", "com.apple.quicklook.ThumbnailsA"):
        assert _process_excluded(process, set(DEFAULT_EXCLUDED_PROCESSES)), process
    assert not _process_excluded("cat", set(DEFAULT_EXCLUDED_PROCESSES))


def test_dedupe_ignores_thread_ids(monkeypatch, tmp_path) -> None:
    writer = AlarmWriter(str(tmp_path / "hp.log"))
    lines = [
        _line("open", "/tmp/honey.txt", pid=100 + i, process="suspicious")
        for i in range(5)
    ]
    outcome = asyncio.run(
        watch(
            "/tmp/honey.txt",
            alarm_writer=writer,
            stop=asyncio.Event(),
            executor=_executor(lines),
            dedupe_seconds=1.0,
        )
    )
    assert len(outcome.events) == 1
    assert outcome.duplicates_suppressed == 4


def test_pty_stream_captures_line_buffered_output_before_stop() -> None:
    """A PTY gives the child line buffering; lines arrive before Ctrl-C."""
    # No -u and no flush(): with a plain pipe these lines would be buffered and
    # lost when the child is terminated. A PTY must make them available.
    code = "import time\nprint('pty-first')\nprint('pty-second')\ntime.sleep(10)\n"
    received: list[str] = []
    stop = asyncio.Event()

    async def go():
        async def stopper():
            await asyncio.sleep(0.5)
            stop.set()

        asyncio.create_task(stopper())
        return await stream_command_via_pty(
            [sys.executable, "-c", code], on_line=received.append, stop=stop
        )

    result = asyncio.run(go())
    assert "pty-first" in received
    assert "pty-second" in received
    assert result.error is None
    assert result.exited_early is False
    assert stop.is_set()


def test_pty_stream_drains_lines_and_flags_early_exit() -> None:
    """Lines written just before a child exits are drained, not lost."""
    code = "print('drained-on-exit')\n"
    received: list[str] = []
    result = asyncio.run(
        stream_command_via_pty(
            [sys.executable, "-c", code],
            on_line=received.append,
            stop=asyncio.Event(),
            max_seconds=5,
        )
    )
    assert "drained-on-exit" in received
    assert result.exited_early is True
    assert result.exit_code == 0
