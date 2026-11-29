"""Tests for the safe subprocess runner (T-01-12).

All commands are standard, available binaries; nothing depends on the
developer's live Mac as a dataset.
"""

import asyncio
import sys

from core.execution.subprocess_runner import (
    redact_secrets,
    run_command,
    stream_command,
)


def _run(coro):
    return asyncio.run(coro)


def test_redact_secrets_hides_obvious_secrets() -> None:
    text = "password=hunter2 token=abc123 bearer xyz secret_key=s3cr3t"
    out = redact_secrets(text)
    assert "hunter2" not in out
    assert "abc123" not in out
    assert "s3cr3t" not in out
    assert "bearer" not in out
    assert out.count("[REDACTED]") == 4


def test_redact_secrets_leaves_plain_text_intact() -> None:
    text = "everything is normal here, move along"
    assert redact_secrets(text) == text


def test_runs_simple_command_and_preserves_exit_code() -> None:
    result = _run(run_command([sys.executable, "-c", "print('hello')"]))
    assert result.succeeded
    assert result.exit_code == 0
    assert result.stdout.strip() == "hello"
    assert not result.timed_out
    assert not result.output_truncated
    assert result.duration_seconds >= 0


def test_nonzero_exit_code_is_preserved() -> None:
    result = _run(run_command([sys.executable, "-c", "import sys; sys.exit(3)"]))
    assert result.exit_code == 3
    assert not result.succeeded
    assert not result.timed_out


def test_injection_shaped_argument_is_passed_literally() -> None:
    # A shell-injection-shaped argument must be data, not interpreted by a shell.
    result = _run(run_command(["echo", "; rm -rf /; echo pwned"]))
    assert result.succeeded
    assert "; rm -rf /; echo pwned" in result.stdout


def test_missing_executable_is_recorded_not_raised() -> None:
    result = _run(run_command(["/nonexistent/path/to/tool", "--flag"]))
    assert not result.succeeded
    assert result.exit_code is None
    assert result.error is not None
    assert "executable not found" in result.error


def test_timeout_does_not_hang() -> None:
    result = _run(
        run_command(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            timeout=0.2,
        )
    )
    assert result.timed_out is True
    assert result.exit_code is not None  # process was killed, exit code surfaced
    assert result.duration_seconds < 5  # bounded by timeout, not the 10s sleep


def test_output_truncation_caps_large_output() -> None:
    # Generate the large payload at runtime (small argv) to avoid OS arg
    # limits. Use space-separated tokens so the base64 redaction pattern does
    # not collapse the payload.
    result = _run(
        run_command(
            [
                sys.executable,
                "-c",
                "import sys; sys.stdout.write('aaa bbb ccc ' * 2_500_000)",
            ],
            max_output=1024,
        )
    )
    assert result.output_truncated is True
    assert len(result.stdout) <= 1024 + 200  # truncation notice
    assert result.stdout.startswith("aaa bbb ccc ")


def test_secret_redaction_in_captured_output() -> None:
    result = _run(run_command(["echo", "password=hunter2 here"]))
    assert result.succeeded
    assert "hunter2" not in result.stdout
    assert "[REDACTED]" in result.stdout


def test_version_capture() -> None:
    result = _run(
        run_command([sys.executable, "--version"], capture_version=True, timeout=5.0)
    )
    assert result.succeeded
    assert result.version is not None
    assert "Python" in result.version


def test_empty_command_is_reported_as_error() -> None:
    result = _run(run_command([]))
    assert not result.succeeded
    assert result.exit_code is None
    assert result.error is not None


def test_stream_command_delivers_each_line_without_buffering() -> None:
    seen: list[str] = []
    result = _run(
        stream_command(
            [sys.executable, "-c", "print('a'); print('b'); print('c')"],
            on_line=seen.append,
            timeout=5.0,
        )
    )
    assert result.succeeded
    assert seen == ["a", "b", "c"]
    assert result.stdout == ""  # nothing retained in memory


def test_stream_command_reports_line_cap() -> None:
    seen: list[str] = []
    result = _run(
        stream_command(
            [sys.executable, "-c", "print('a'); print('b'); print('c')"],
            on_line=seen.append,
            timeout=5.0,
            max_lines=2,
        )
    )
    assert result.succeeded
    assert result.output_truncated is True
    assert seen == ["a", "b"]


def test_stream_command_redacts_secrets_per_line() -> None:
    seen: list[str] = []
    result = _run(
        stream_command(
            [sys.executable, "-c", "print('password=hunter2')"],
            on_line=seen.append,
            timeout=5.0,
        )
    )
    assert result.succeeded
    assert "hunter2" not in seen[0]
    assert "[REDACTED]" in seen[0]
