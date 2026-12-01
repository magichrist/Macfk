"""Safe subprocess runner for MacSOC.

Security rules enforced here (First.md §12/§13; subagent contract §7):

- **Argument arrays only**: never ``shell=True``. Every argument is passed as
  literal data, so injection-shaped arguments cannot be interpreted by a shell.
- **Always timeout**: every call bounds wall-clock time.
- **Output-size cap**: stdout/stderr are truncated at a configurable limit.
- **Executable path validation**: the executable must be resolvable and runnable.
- **Exit-code preservation**: the underlying exit code is surfaced, including on
  timeout and on missing-executable errors.
- **Tool-version recording**: best-effort ``--version`` capture.
- **Secret redaction**: secret-like substrings are redacted from captured
  output before it is stored or displayed.

Nothing in this module performs system modification; it is a pure execution
primitive used by modules and the execution engine.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

# Secret-like substrings redacted from captured output.
_SECRET_PATTERNS = [
    re.compile(
        r"(?i)\b\w*(?:password|passwd|pwd|secret|token|api[_-]?key|"
        r"api[_-]?token|access[_-]?token|private[_-]?key|client[_-]?secret)\w*"
        r"\s*[:=]\s*\S+"
    ),
    re.compile(r"(?i)\b(bearer|token)\s+[A-Za-z0-9._-]+\b"),
    re.compile(r"\b[A-Za-z0-9+/]{64,}={0,2}\b"),  # long base64 blobs (possible keys)
]

DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_OUTPUT = 1_048_576  # 1 MiB
VERSION_TIMEOUT = 5.0


def redact_secrets(text: str) -> str:
    """Return ``text`` with secret-like substrings replaced by ``[REDACTED]``."""
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def _decode(data: bytes | None) -> str:
    if data is None:
        return ""
    return data.decode("utf-8", errors="replace")


def _truncate(text: str, max_output: int) -> str:
    if len(text) <= max_output:
        return text
    return text[:max_output] + f"\n... [output truncated at {max_output} bytes] ..."


@dataclass
class SubprocessResult:
    """Outcome of a single :func:`run_command` invocation."""

    command: list[str]
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    output_truncated: bool
    duration_seconds: float
    version: str | None = None
    error: str | None = None
    # True when the child exited on its own before the caller asked it to stop.
    # Long-lived watchers use this to avoid reporting a dead watch as SUCCESS.
    exited_early: bool = False

    @property
    def succeeded(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and self.error is None


def _resolve_executable(command: list[str]) -> str:
    """Validate and return the executable path to run.

    Path-like executables must exist and be executable. Bare names are resolved
    against ``PATH``. Raises when the executable cannot be located or run.
    """
    executable = command[0]
    if not executable:
        raise ValueError("command must be a non-empty list")
    if "/" in executable or executable.startswith(("./", "../")):
        path = Path(executable)
        if not path.exists():
            raise FileNotFoundError(f"executable not found: {executable}")
        if not os.access(path, os.X_OK):
            raise PermissionError(f"executable not executable: {executable}")
        return str(path)
    located = shutil.which(executable)
    if located is None:
        raise FileNotFoundError(f"executable not found in PATH: {executable}")
    return located


async def _detect_version(executable: str) -> str | None:
    """Best-effort ``<executable> --version`` capture (bounded, never fatal)."""
    try:
        resolved = _resolve_executable([executable])
    except Exception:
        return None
    try:
        out = await run_command(
            [resolved, "--version"], timeout=VERSION_TIMEOUT, max_output=4096
        )
        if out.exit_code == 0 and out.stdout.strip():
            return out.stdout.strip().splitlines()[0].strip()
    except Exception:
        pass
    return None


async def run_command(
    command: list[str],
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_output: int = DEFAULT_MAX_OUTPUT,
    capture_version: bool = False,
) -> SubprocessResult:
    """Run ``command`` as a subprocess safely and return :class:`SubprocessResult`.

    The call never raises for missing executables or timeouts; those are
    recorded on the returned result so callers (modules, engine) can treat them
    as ordinary failures instead of crashing.
    """
    start = time.monotonic()
    result = SubprocessResult(
        command=list(command),
        exit_code=None,
        stdout="",
        stderr="",
        timed_out=False,
        output_truncated=False,
        duration_seconds=0.0,
    )

    if not command:
        result.error = "command must be a non-empty list"
        result.duration_seconds = time.monotonic() - start
        return result

    # Validate the executable path before spawning.
    try:
        executable = _resolve_executable(command)
    except (FileNotFoundError, PermissionError, ValueError, OSError) as exc:
        result.error = str(exc)
        result.duration_seconds = time.monotonic() - start
        return result

    try:
        proc = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except (FileNotFoundError, PermissionError, OSError) as exc:
        result.error = str(exc)
        result.duration_seconds = time.monotonic() - start
        return result

    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            proc.communicate(), timeout=timeout
        )
        result.exit_code = proc.returncode
    except TimeoutError:
        result.timed_out = True
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        await proc.wait()
        result.exit_code = proc.returncode
        stdout_bytes, stderr_bytes = b"", b""

    raw_stdout = _decode(stdout_bytes)
    raw_stderr = _decode(stderr_bytes)
    result.stdout = _truncate(redact_secrets(raw_stdout), max_output)
    result.stderr = _truncate(redact_secrets(raw_stderr), max_output)
    result.output_truncated = (
        len(raw_stdout) > max_output or len(raw_stderr) > max_output
    )
    result.duration_seconds = time.monotonic() - start

    if capture_version:
        result.version = await _detect_version(executable)

    return result


async def stream_command(
    command: list[str],
    *,
    on_line: Callable[[str], None],
    timeout: float = DEFAULT_TIMEOUT,
    max_lines: int | None = None,
    max_output: int = DEFAULT_MAX_OUTPUT,
) -> SubprocessResult:
    """Run ``command`` and hand each stdout line to ``on_line`` as it arrives.

    Unlike :func:`run_command`, stdout is never buffered in memory, so large
    read-only captures (e.g. ``log show``) can be parsed incrementally without
    an arbitrary byte cap silently cutting the evidence short. All the same
    safety rules apply: argument arrays, executable validation, timeout,
    secret redaction, and exit-code preservation.
    """
    start = time.monotonic()
    result = SubprocessResult(
        command=list(command),
        exit_code=None,
        stdout="",  # streamed to on_line; nothing retained here
        stderr="",
        timed_out=False,
        output_truncated=False,
        duration_seconds=0.0,
    )

    if not command:
        result.error = "command must be a non-empty list"
        result.duration_seconds = time.monotonic() - start
        return result

    try:
        _resolve_executable(command)
    except (FileNotFoundError, PermissionError, ValueError, OSError) as exc:
        result.error = str(exc)
        result.duration_seconds = time.monotonic() - start
        return result

    try:
        proc = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except (FileNotFoundError, PermissionError, OSError) as exc:
        result.error = str(exc)
        result.duration_seconds = time.monotonic() - start
        return result

    async def _pump_stdout() -> bool:
        count = 0
        truncated = False
        assert proc.stdout is not None
        async for raw in proc.stdout:
            count += 1
            if max_lines is not None and count > max_lines:
                truncated = True
                continue  # keep draining so the child never blocks on a full pipe
            on_line(redact_secrets(_decode(raw).rstrip("\r\n")))
        return truncated

    async def _pump_stderr() -> bytes:
        assert proc.stderr is not None
        chunks: list[bytes] = []
        async for raw in proc.stderr:
            chunks.append(raw)
        return b"".join(chunks)

    truncated = False
    stderr_bytes = b""
    try:
        truncated, stderr_bytes = await asyncio.wait_for(
            asyncio.gather(_pump_stdout(), _pump_stderr()), timeout=timeout
        )
        result.exit_code = proc.returncode
        result.output_truncated = truncated
    except TimeoutError:
        result.timed_out = True
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        await proc.wait()
        result.exit_code = proc.returncode

    result.stderr = _truncate(redact_secrets(_decode(stderr_bytes)), max_output)
    result.duration_seconds = time.monotonic() - start
    return result


async def stream_command_until_stopped(
    command: list[str],
    *,
    on_line: Callable[[str], None],
    stop: asyncio.Event,
    max_seconds: float | None = None,
) -> SubprocessResult:
    """Stream a long-lived read-only command until ``stop`` is set.

    This is the cancellable sibling of :func:`stream_command`: the child is
    terminated as soon as the stop event fires (or ``max_seconds`` elapses), so
    a realtime watcher never leaves an orphaned ``fs_usage`` process behind.
    The same safety rules apply — argument arrays, executable validation,
    secret redaction, bounded stderr and exit-code preservation.

    ``on_line`` is called with each stdout line as it arrives; stdout is never
    buffered in memory. A set stop event, a timeout and a child that exits on
    its own are all normal, non-error outcomes — callers decide what each one
    means for their result.
    """
    start = time.monotonic()
    result = SubprocessResult(
        command=list(command),
        exit_code=None,
        stdout="",
        stderr="",
        timed_out=False,
        output_truncated=False,
        duration_seconds=0.0,
    )
    if not command:
        result.error = "command must be a non-empty list"
        result.duration_seconds = time.monotonic() - start
        return result
    try:
        _resolve_executable(command)
    except (FileNotFoundError, PermissionError, ValueError, OSError) as exc:
        result.error = str(exc)
        result.duration_seconds = time.monotonic() - start
        return result

    try:
        proc = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except (FileNotFoundError, PermissionError, OSError) as exc:
        result.error = str(exc)
        result.duration_seconds = time.monotonic() - start
        return result

    async def _pump_stdout() -> None:
        assert proc.stdout is not None
        async for raw in proc.stdout:
            if stop.is_set():
                break
            on_line(redact_secrets(_decode(raw).rstrip("\r\n")))

    # Keep stderr chunks in a shared list: when a watch is stopped we cancel
    # the pump task, but any diagnostic the child already wrote is still
    # valuable and must not be lost.
    stderr_chunks: list[bytes] = []

    async def _pump_stderr() -> None:
        assert proc.stderr is not None
        async for raw in proc.stderr:
            stderr_chunks.append(raw)

    pump_task = asyncio.create_task(_pump_stdout())
    stderr_task = asyncio.create_task(_pump_stderr())
    stop_task = asyncio.create_task(stop.wait())
    pending: set[asyncio.Task] = set()
    early_exit = False
    try:
        done, pending = await asyncio.wait(
            {pump_task, stderr_task, stop_task},
            timeout=max_seconds if max_seconds and max_seconds > 0 else None,
            return_when=asyncio.FIRST_COMPLETED,
        )
        if not done and max_seconds and max_seconds > 0:
            result.timed_out = True
        # A child that exited on its own, without a stop request or timeout,
        # means the watch is no longer active. Callers must report that gap.
        early_exit = (
            proc.returncode is not None
            and not stop.is_set()
            and not result.timed_out
            and not result.error
        )
        result.exit_code = proc.returncode
    except Exception as exc:  # cancellation or pump failure: still clean up
        result.error = str(exc) or type(exc).__name__
    finally:
        for task in (pump_task, stderr_task, stop_task):
            if not task.done():
                task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        if proc.returncode is None:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except TimeoutError:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()
        result.exit_code = proc.returncode

    result.exited_early = early_exit
    result.stderr = _truncate(
        redact_secrets(_decode(b"".join(stderr_chunks))), DEFAULT_MAX_OUTPUT
    )
    result.duration_seconds = time.monotonic() - start
    return result
