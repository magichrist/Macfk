"""Realtime, read-only file-access watcher for Honeypot.

Uses macOS ``fs_usage`` (root required) as an OSLogStore-adjacent, read-only
source of filesystem syscalls: ``open``, ``read``, ``write``, ``close``,
``unlink``, ``rename`` and friends. Path-bearing events are matched directly;
descriptor-based events are correlated back to the path recorded at ``open``.
Every match is appended to the alarm log immediately, then also returned as a
:class:`FileAccessEvent` for observations and findings.

No process is blocked, killed or modified. The watch ends on a stop signal, a
configured time/event limit, or Ctrl-C; the child is always terminated.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from core.execution.subprocess_runner import run_command, stream_command_until_stopped

from .models import FileAccessEvent, HoneypotOutcome

FS_USAGE = "/usr/bin/fs_usage"
DEFAULT_ALARM_LOG = "/var/log/hp-macfk.log"

# Operations worth alarming on. Metadata checks (stat/getattrlist/access)
# and close() are deliberately excluded: Finder, Spotlight, QuickLook and
# filecoordinationd issue those continuously on every Desktop file and are
# not a user opening or reading the decoy. They can still be enabled in
# config if an investigation needs them.
DEFAULT_OPERATIONS = frozenset(
    {
        "open",
        "openat",
        "open_nocancel",
        "read",
        "read_nocancel",
        "readv",
        "write",
        "write_nocancel",
        "writev",
        "unlink",
        "rename",
        "chmod",
        "chown",
        "symlink",
        "mkdir",
        "rmdir",
        "execve",
        "mmap",
    }
)

# Background macOS services that constantly inspect Desktop files. They are
# real syscalls but not meaningful honeypot alarms by default.
DEFAULT_EXCLUDED_PROCESSES = frozenset(
    {
        "Finder",
        "mds",
        "mds_stores",
        "mdworker",
        "mdworker_shared",
        "filecoordinationd",
        "com.apple.quicklook",
        "com.apple.Spotlight",
        "Spotlight",
        "sysmond",
        "launchd",
        "kernel_task",
        "fs_usage",
        "macfk",
        "python",
        "python3",
    }
)
PATH_BEARING_OPS = frozenset(
    {
        "open",
        "openat",
        "open_nocancel",
        "unlink",
        "rename",
        "chmod",
        "chown",
        "stat",
        "lstat",
        "access",
        "symlink",
        "mkdir",
        "rmdir",
        "execve",
    }
)

_TIME_RE = re.compile(r"^\s*(\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(\S+)")
_FD_RE = re.compile(r"^F=(0x[0-9a-fA-F]+|\d+)$")
_PROC_RE = re.compile(r"^([^\s.]+(?:\.[^\s]+)*?)\.(\d+)$")


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _build_fs_usage_command() -> list[str]:
    """Build the read-only ``fs_usage`` invocation (argument array, no shell)."""
    # -F keeps the *front* of a truncated pathname instead of the tail, so a
    # known watched path can still be recognised when fs_usage clips it.
    return [FS_USAGE, "-w", "-F", "-f", "filesys"]


@dataclass(frozen=True)
class ParsedLine:
    """A best-effort parse of one fs_usage stdout line."""

    native_timestamp: str
    operation: str
    fd: str | None
    path: str | None
    process: str | None
    pid: int | None
    detail: str


def parse_fs_usage_line(line: str) -> ParsedLine | None:
    """Parse one ``fs_usage`` line.

    The exact column layout depends on terminal width and macOS version, so
    the parser is deliberately tolerant: it anchors on the leading timestamp
    and syscall, then extracts the first file descriptor, the longest
    absolute path, and a trailing ``process.pid`` token. Lines that do not
    match that shape return ``None`` and are counted as unparsed, never
    fabricated into an event.
    """
    text = line.strip()
    match = _TIME_RE.match(text)
    if not match:
        return None
    native_timestamp, operation = match.group(1), match.group(2).lower()
    tokens = text[match.end() :].split()
    fd: str | None = None
    path: str | None = None
    process: str | None = None
    pid: int | None = None
    for token in tokens:
        fd_match = _FD_RE.match(token)
        if fd_match and fd is None:
            fd = fd_match.group(1)
            continue
        if token.startswith("/") and (path is None or len(token) > len(path)):
            path = token.rstrip(".,:;")
            continue
        proc_match = _PROC_RE.match(token)
        if proc_match:
            process = proc_match.group(1)
            pid = int(proc_match.group(2))
    return ParsedLine(
        native_timestamp=native_timestamp,
        operation=operation,
        fd=fd,
        path=path,
        process=process,
        pid=pid,
        detail=" ".join(tokens),
    )


class AlarmWriter:
    """Append one JSON alarm line per access, flushing immediately."""

    def __init__(self, path: str) -> None:
        # Resolve once so a relative -w path means the same thing after sudo.
        self.path = str(Path(path).expanduser().resolve())
        self.written = 0
        self.errors: list[str] = []

    def prepare(self) -> None:
        """Create/validate the alarm log before the watch starts.

        With ``-w`` the user chose the destination, so a bad path must fail
        immediately rather than on the first alarm. The file is created empty
        (no marker lines) so a quiet session still leaves a usable log path.
        """
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            descriptor = os.open(self.path, flags, 0o644)
            os.close(descriptor)
        except OSError as exc:
            self.errors.append(f"could not open alarm log {self.path}: {exc}")

    def write(self, event: FileAccessEvent) -> bool:
        payload = {
            "alarm": "honeypot_file_access",
            "module": "honeypot",
            "timestamp": event.timestamp,
            "native_timestamp": event.native_timestamp,
            "target": event.path,
            "operation": event.operation,
            "process": event.process,
            "pid": event.pid,
            "fd": event.fd,
            "detail": event.detail,
        }
        line = json.dumps(payload, sort_keys=True, ensure_ascii=False) + "\n"
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            descriptor = os.open(self.path, flags, 0o644)
            try:
                os.write(descriptor, line.encode("utf-8"))
            finally:
                os.close(descriptor)
        except OSError as exc:
            self.errors.append(f"could not write alarm log {self.path}: {exc}")
            return False
        self.written += 1
        return True


def _same_path(candidate: str, target: str, aliases: tuple[str, ...] = ()) -> bool:
    """Match an fs_usage pathname to the watched path using **strings only**.

    This function runs for every event line. It must never call ``stat``,
    ``Path.resolve()`` or any other syscall: doing so generates more fs_usage
    events, which this watcher then sees — a self-feeding alarm loop. Symlink
    aliases are resolved once at startup and passed in via ``aliases``.

    ``fs_usage`` prints at most 28 bytes of a pathname; with ``-F`` the front
    is kept, otherwise the tail is. Both clipped forms are accepted.
    """
    text = str(candidate or "").strip()
    if not text:
        return False
    targets = tuple(dict.fromkeys((target, *aliases)))
    for resolved_target in targets:
        base = str(resolved_target).rstrip("/")
        if text.startswith(("...", "…")):
            tail = text.lstrip(".…")
            if tail and base.endswith(tail):
                return True
            continue
        if text.endswith(("...", "…")):
            head = text.rstrip(".…")
            if head and base.startswith(head):
                return True
            continue
        if text.rstrip("/") == base or text.startswith(base + "/"):
            return True
        # Unmarked clipping: accept only a long, unambiguous fragment that
        # continues *inside* a component. A clean parent directory or a bare
        # filename is not a clipped pathname.
        if len(text) >= 20 and base.startswith(text) and not base.startswith(text + "/"):
            return True
        if len(text) >= 20 and base.endswith(text) and not base.endswith("/" + text):
            return True
    return False


def _path_aliases(path: str) -> tuple[str, ...]:
    """Return the /private and non-/private spellings of an absolute path.

    macOS symlinks ``/etc``, ``/tmp`` and ``/var`` into ``/private``. Both
    spellings can appear in fs_usage output, so both are precomputed once at
    startup instead of calling resolve() for every event.
    """
    text = str(path or "").rstrip("/") or "/"
    variants = [text]
    if text.startswith("/private/"):
        variants.append(text[len("/private") :])
    elif text.startswith("/"):
        variants.append("/private" + text)
    return tuple(dict.fromkeys(variants))


def _process_excluded(process: str | None, excluded: set[str]) -> bool:
    """Exclude self-generated noise, including versioned names.

    fs_usage wide mode prints ``python3.14.15489105``: the process name is
    ``python3.14`` and the trailing number is a thread id. A bare ``python3``
    exclusion must still match it.
    """
    name = (process or "").lower()
    for entry in excluded:
        needle = entry.lower()
        if name == needle or name.startswith((needle + ".", needle + "-")):
            return True
    return False


async def watch(
    target: str,
    *,
    alarm_writer: AlarmWriter,
    stop: asyncio.Event,
    executor: Callable[..., object] | None = None,
    max_seconds: float = 0,
    max_events: int = 0,
    operations: set[str] | None = None,
    exclude_processes: set[str] | None = None,
    verify: bool = True,
    dedupe_seconds: float = 1.0,
) -> HoneypotOutcome:
    """Watch ``target`` until ``stop`` fires or a configured limit is reached.

    ``executor`` is injectable for offline tests. The default streams the
    shared ``fs_usage`` command through
    :func:`core.execution.subprocess_runner.stream_command_until_stopped`.
    """
    started = time.monotonic()
    watched_ops = operations if operations is not None else set(DEFAULT_OPERATIONS)
    excluded = (
        set(DEFAULT_EXCLUDED_PROCESSES)
        if exclude_processes is None
        else set(exclude_processes)
    )
    events: list[FileAccessEvent] = []
    warnings: list[str] = []
    errors: list[str] = []
    gaps: list[str] = []
    unparsed = 0
    fd_paths: dict[tuple[int | None, str], str] = {}
    stop_reason = "stopped"
    probe_state = {"active": False, "seen": False}
    # Resolve symlinks ONCE, before the watcher starts. Doing this per event
    # would itself generate fs_usage events and feed an alarm loop.
    target_aliases = tuple(
        dict.fromkeys(
            [*_path_aliases(target), *_path_aliases(str(Path(target).resolve()))]
        )
    )
    duplicates = 0
    last_seen: dict[tuple[str, str, str | None], float] = {}

    cmd = _build_fs_usage_command()

    def _reserve(event: FileAccessEvent) -> bool:
        if max_events > 0 and len(events) >= max_events:
            return False
        events.append(event)
        alarm_writer.write(event)
        return True

    def on_line(line: str) -> None:
        nonlocal unparsed, stop_reason, duplicates
        parsed = parse_fs_usage_line(line)
        if parsed is None:
            unparsed += 1
            return
        if _process_excluded(parsed.process, excluded):
            return
        key = (parsed.pid, parsed.fd) if parsed.fd else None
        path = parsed.path
        if path is None and key is not None:
            path = fd_paths.get(key)
        if path is None or not _same_path(path, target, target_aliases):
            return
        if parsed.operation in PATH_BEARING_OPS and parsed.path and key is not None:
            fd_paths[key] = parsed.path
        if parsed.operation not in watched_ops:
            return
        if probe_state["active"]:
            # Controlled startup probe: proof the watcher is live, not an
            # alarm and never a finding.
            probe_state["seen"] = True
            return
        # Collapse bursts of identical syscalls (a single `cat` produces many
        # read events). One alarm per operation/path/process per short window
        # is enough; the count is reported so nothing is silently hidden.
        # Thread ids differ between identical events from one process, so
        # dedupe on operation/path/process only.
        signature = (parsed.operation, path, parsed.process)
        now = time.monotonic()
        if dedupe_seconds > 0 and now - last_seen.get(signature, 0.0) < dedupe_seconds:
            duplicates += 1
            return
        last_seen[signature] = now
        event = FileAccessEvent(
            timestamp=_utc_now(),
            native_timestamp=parsed.native_timestamp,
            operation=parsed.operation,
            path=path,
            process=parsed.process,
            pid=parsed.pid,
            fd=parsed.fd,
            detail=parsed.detail,
        )
        if not _reserve(event):
            stop_reason = "max_events"
            stop.set()  # end the real watcher, not just the fake one

    real_executor = executor is None
    if real_executor:

        async def executor(cmd, on_line, stop):  # type: ignore[no-redef]
            return await stream_command_until_stopped(
                cmd, on_line=on_line, stop=stop, max_seconds=max_seconds or None
            )

    task = asyncio.create_task(executor(cmd, on_line, stop))  # type: ignore[operator]
    try:
        if verify and real_executor:
            # Real watcher only: prove it sees the watched path before we call
            # the session healthy. The probe is excluded from alarms/findings.
            await asyncio.sleep(0.4)
            probe_state["active"] = True
            try:
                # A real read produces open/read events, which are the ops the
                # watcher actually alarms on (metadata ops are ignored).
                await run_command(["/bin/cat", target], timeout=5.0)
            except Exception:  # pragma: no cover - probe is best-effort
                pass
            await asyncio.sleep(1.2)
            probe_state["active"] = False
            if not probe_state["seen"]:
                gaps.append("watcher_probe")
                errors.append(
                    "the watcher did not observe a controlled read of the "
                    "watched path; alarms may be incomplete. Verify fs_usage "
                    "with: sudo fs_usage -w -F -f filesys"
                )
                stop_reason = "probe_failed"
        result = await task
    except asyncio.CancelledError:
        stop.set()
        stop_reason = "cancelled"
        try:
            await asyncio.gather(task, return_exceptions=True)
        finally:
            raise
    except Exception as exc:  # a watcher failure must become a result, not a crash
        errors.append(f"filesystem watch failed: {type(exc).__name__}: {exc}")
        gaps.append("fs_usage")
        stop.set()
        await asyncio.gather(task, return_exceptions=True)
        result = None

    if result is not None:
        if result.error:
            errors.append(result.error)
            gaps.append("fs_usage")
        if result.timed_out:
            stop_reason = "max_seconds"
        if result.exited_early:
            # The watch is dead even though the command "succeeded". Never
            # report a silent SUCCESS for an inactive watcher.
            detail = result.stderr.strip() or f"exit code {result.exit_code}"
            errors.append(
                "fs_usage exited before the watch was stopped; no path was "
                f"being monitored after that point ({detail}). Check the tool "
                "directly with: sudo fs_usage -w -F -f filesys"
            )
            gaps.append("fs_usage")
            stop_reason = "watcher_exited"
        if not result.succeeded and not result.error and not result.timed_out:
            detail = result.stderr.strip() or f"exit code {result.exit_code}"
            errors.append(f"fs_usage exited unsuccessfully: {detail}")
            gaps.append("fs_usage")
        if result.output_truncated:
            warnings.append("fs_usage output was truncated")
        if stop.is_set() and stop_reason == "stopped":
            stop_reason = "signal"

    errors.extend(alarm_writer.errors)
    if alarm_writer.errors:
        gaps.append("alarm_log")
        stop_reason = "alarm_log_unavailable"
    if unparsed:
        warnings.append(f"{unparsed} fs_usage lines could not be parsed")
    if duplicates:
        warnings.append(f"{duplicates} repeated identical alarms were collapsed")

    return HoneypotOutcome(
        events=events,
        alarms_written=alarm_writer.written,
        alarm_log=alarm_writer.path,
        gaps=gaps,
        errors=errors,
        warnings=warnings,
        tools_used=["fs_usage"],
        unparsed_lines=unparsed,
        duplicates_suppressed=duplicates,
        duration_seconds=round(time.monotonic() - started, 2),
        stop_reason=stop_reason,
    )


def ensure_root(alarm_log: str | None = None) -> tuple[bool, str]:
    """Return whether the process is root, with a usable diagnostic.

    ``fs_usage`` always needs root. The default ``/var/log`` alarm log is also
    root-owned; a user-supplied ``-w`` path is not, so the message reflects
    whichever destination is actually in use.
    """
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if is_root:
        return True, ""
    why = "fs_usage uses the kernel tracing facility, which requires root"
    if not alarm_log:
        why += " and the default alarm log /var/log/hp-macfk.log is root-owned"
    suffix = " Re-run as: sudo macfk run honeypot <path>"
    if alarm_log:
        suffix = f" Re-run as: sudo macfk run honeypot <path> -w {alarm_log}"
    return False, f"honeypot requires root: {why}.{suffix}"
