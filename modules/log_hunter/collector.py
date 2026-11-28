"""Read-only Unified Log collectors for LogHunter.

Collects a *snapshot* of Unified Log entries using macOS ``log`` command-line
tooling (OSLogStore command-line fallback per First.md §8.5), with custom
predicates, time-range filtering, process/subsystem predicates, and event
export. Never performs continuous telemetry or any system modification.

All subprocess execution uses argument arrays via the shared
:func:`core.execution.subprocess_runner.run_command` (timeouts, output caps,
no shell=True). Collection supports a ``fixture_dir`` for synthetic, offline
testing so nothing depends on the developer's live Mac.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from uuid import uuid4

from core.execution.subprocess_runner import SubprocessResult, run_command

from .models import LogHunterOutcome, LogRecord

_LOG = "/usr/bin/log"

_TIME_FMT = "%Y-%m-%d %H:%M:%S"

# Event types LogHunter normalizes log entries into. Unknown entries keep a
# generic "log_entry" type.
KNOWN_EVENT_TYPES = (
    "auth_failure",
    "login",
    "logout",
    "sudo",
    "ssh",
    "exec",
    "launchd",
    "tcc_change",
    "xprotect_event",
    "gatekeeper_event",
    "system_extension_event",
    "network_event",
    "install_activity",
    "config_change",
    "crash",
    "log_entry",
)


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


# --------------------------------------------------------------------------- pure parsers / filters (testable)


def _new_record_id() -> str:
    return uuid4().hex


def parse_log_line(line: str) -> LogRecord | None:
    """Parse one JSONL log line into a :class:`LogRecord`.

    Synthetic fixture format (one JSON object per line)::

        {"timestamp": "2026-01-01T10:00:00+00:00", "process": "sudo",
         "pid": 123, "process_start_time": "2026-01-01T09:00:00+00:00",
         "subsystem": "com.apple.sudo", "category": "auth",
         "event_type": "sudo", "message": "authentication failure",
         "user": "alice", "uid": 501}

    Pure function: feed it synthetic lines in tests. No dependence on a live
    Mac.
    """
    line = line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        # Fall back to treating the raw line as a message-only entry.
        return LogRecord(
            timestamp=_utc_now(),
            message=line,
            event_type="log_entry",
            source="unified_log",
        )
    if not isinstance(data, dict):
        return None
    return LogRecord(
        timestamp=str(data.get("timestamp") or _utc_now()),
        process=data.get("process"),
        pid=data.get("pid"),
        process_start_time=data.get("process_start_time"),
        subsystem=data.get("subsystem"),
        category=data.get("category"),
        event_type=data.get("event_type") or "log_entry",
        message=str(data.get("message") or ""),
        user=data.get("user"),
        uid=data.get("uid"),
        source=str(data.get("source") or "unified_log"),
    )


def _match_filter(value: str | None, pattern: str | None) -> bool:
    """Case-insensitive substring match; None pattern matches everything."""
    if pattern is None or pattern == "":
        return True
    if value is None:
        return False
    return pattern.lower() in str(value).lower()


def _within_time_range(
    timestamp: str | None, start_time: str | None, end_time: str | None
) -> bool:
    """Return True when ``timestamp`` falls within [start_time, end_time]."""
    if timestamp is None:
        return True
    try:
        ts = _parse_utc(timestamp)
    except ValueError:
        return True  # unparseable timestamps are kept, not dropped
    if start_time is not None:
        try:
            if ts < _parse_utc(start_time):
                return False
        except ValueError:
            pass
    if end_time is not None:
        try:
            if ts > _parse_utc(end_time):
                return False
        except ValueError:
            pass
    return True


def _parse_utc(value: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp, tolerating a trailing 'Z'."""
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def filter_records(
    records: list[LogRecord],
    *,
    start_time: str | None = None,
    end_time: str | None = None,
    process: str | None = None,
    subsystem: str | None = None,
    event_types: list[str] | None = None,
    custom_predicate: str | None = None,
    limit: int | None = None,
) -> tuple[list[LogRecord], int]:
    """Apply time-range, process, subsystem, event-type and predicate filters.

    ``custom_predicate`` is treated as a regex searched against the message.
    Returns ``(filtered_records, filtered_out_count)``. Pure function.
    """
    predicate_regex = re.compile(custom_predicate) if custom_predicate else None
    event_type_set = set(event_types) if event_types else None

    filtered: list[LogRecord] = []
    filtered_out = 0
    for record in records:
        if not _within_time_range(record.timestamp, start_time, end_time):
            filtered_out += 1
            continue
        if not _match_filter(record.process, process):
            filtered_out += 1
            continue
        if not _match_filter(record.subsystem, subsystem):
            filtered_out += 1
            continue
        if event_type_set is not None and record.event_type not in event_type_set:
            filtered_out += 1
            continue
        if predicate_regex is not None and not predicate_regex.search(
            record.message or ""
        ):
            filtered_out += 1
            continue
        filtered.append(record)

    if limit is not None and limit >= 0 and len(filtered) > limit:
        filtered_out += len(filtered) - limit
        filtered = filtered[:limit]

    return filtered, filtered_out


# --------------------------------------------------------------------------- live collection


def _build_log_show_command(
    *,
    start_time: str | None = None,
    end_time: str | None = None,
    process: str | None = None,
    subsystem: str | None = None,
    event_types: list[str] | None = None,
    custom_predicate: str | None = None,
    limit: int | None = None,
) -> list[str]:
    """Build a read-only ``log show`` invocation for live collection.

    Predicate components are combined with AND. No shell interpretation is
    performed; the command runs as an argument array.
    """
    cmd = [_LOG, "show", "--style", "json", "--info"]

    # Time range.
    if start_time is not None:
        cmd += ["--start", str(start_time)]
    if end_time is not None:
        cmd += ["--end", str(end_time)]

    # Predicate.
    clauses: list[str] = []
    if process:
        clauses.append(f'process CONTAINS[c] "{process}"')
    if subsystem:
        clauses.append(f'subsystem CONTAINS[c] "{subsystem}"')
    if custom_predicate:
        clauses.append(f"({custom_predicate})")
    if clauses:
        cmd += ["--predicate", " AND ".join(clauses)]

    if limit is not None and limit > 0:
        cmd += ["--last", str(limit)]

    return cmd


async def _run(cmd: list[str], *, timeout: float = 60.0) -> SubprocessResult:
    return await run_command(cmd, timeout=timeout, max_output=4_000_000)


def _parse_live_output(stdout: str) -> list[LogRecord]:
    """Parse live ``log show --style json`` output into :class:`LogRecord`."""
    records: list[LogRecord] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        record = parse_log_line(line)
        if record is not None:
            records.append(record)
    return records


# --------------------------------------------------------------------------- public collection API


async def collect_logs(
    executor=run_command,
    *,
    fixture_dir: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    process: str | None = None,
    subsystem: str | None = None,
    event_types: list[str] | None = None,
    custom_predicate: str | None = None,
    limit: int | None = None,
) -> LogHunterOutcome:
    """Collect Unified Log entries and return a :class:`LogHunterOutcome`.

    When ``fixture_dir`` is set, reads ``<fixture_dir>/unified_log.jsonl`` and
    applies filters in pure Python (offline, testable). Otherwise invokes the
    live ``log show`` command. Individual failures are recorded as
    errors/gaps so the module reports PARTIAL instead of silent success.
    """
    tools_used: list[str] = []
    errors: list[str] = []
    gaps: list[str] = []
    records: list[LogRecord] = []

    if fixture_dir:
        tools_used.append("fixture:unified_log.jsonl")
        path = __import__("pathlib").Path(fixture_dir) / "unified_log.jsonl"
        if not path.is_file():
            gaps.append("unified_log_fixture")
            errors.append(f"log fixture unavailable: {path}")
        else:
            try:
                raw = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                gaps.append("unified_log_fixture")
                errors.append(f"could not read log fixture: {exc}")
                raw = ""
            parsed: list[LogRecord] = []
            for line in raw.splitlines():
                record = parse_log_line(line)
                if record is not None:
                    parsed.append(record)
            records, filtered_out = filter_records(
                parsed,
                start_time=start_time,
                end_time=end_time,
                process=process,
                subsystem=subsystem,
                event_types=event_types,
                custom_predicate=custom_predicate,
                limit=limit,
            )
            return LogHunterOutcome(
                records=records,
                gaps=gaps,
                errors=errors,
                tools_used=tools_used,
                filtered_out=filtered_out,
            )
    else:
        tools_used.append("log")
        cmd = _build_log_show_command(
            start_time=start_time,
            end_time=end_time,
            process=process,
            subsystem=subsystem,
            event_types=event_types,
            custom_predicate=custom_predicate,
            limit=limit,
        )
        result = await _run(cmd, timeout=60.0)
        if result.succeeded:
            records = _parse_live_output(result.stdout)
        else:
            errors.append(
                f"Unified Log collection failed: {result.error or result.stderr}"
            )
            gaps.append("unified_log")

    records, filtered_out = filter_records(
        records,
        start_time=start_time,
        end_time=end_time,
        process=process,
        subsystem=subsystem,
        event_types=event_types,
        custom_predicate=custom_predicate,
        limit=limit,
    )

    return LogHunterOutcome(
        records=records,
        gaps=gaps,
        errors=errors,
        tools_used=tools_used,
        filtered_out=filtered_out,
    )
