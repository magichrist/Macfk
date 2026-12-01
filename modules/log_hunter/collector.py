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
from typing import Any
from uuid import uuid4

from core.execution.subprocess_runner import (
    SubprocessResult,
    run_command,
    stream_command,
)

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
    last: str | None = None,
    process: str | None = None,
    subsystem: str | None = None,
    event_types: list[str] | None = None,
    custom_predicate: str | None = None,
    limit: int | None = None,
    debug: bool = False,
) -> list[str]:
    """Build a read-only ``log show`` invocation for live collection.

    Predicate components are combined with AND. No shell interpretation is
    performed; the command runs as an argument array.

    ``last`` is a ``log show`` time window (e.g. ``"15m"``), NOT a record
    count. ``limit`` is a post-collection record cap applied in Python by
    :func:`filter_records`; it must never be passed to ``--last``. Debug
    messages are excluded by ``log`` unless ``--debug`` is passed, so a
    forensic snapshot enables it by default via config.
    """
    # ndjson emits one JSON object per line: streamable and safely truncatable
    # at the output cap, unlike `--style json` which is one giant array.
    cmd = [_LOG, "show", "--style", "ndjson", "--no-pager", "--info"]
    if debug:
        cmd.append("--debug")

    # Time range. An explicit range wins; otherwise use a bounded window so
    # `log show` cannot scan the entire store and stall until the timeout.
    if start_time is not None:
        cmd += ["--start", str(start_time)]
    if end_time is not None:
        cmd += ["--end", str(end_time)]
    if last and start_time is None and end_time is None:
        cmd += ["--last", str(last)]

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

    return cmd


MAX_LIVE_LINES = 1_000_000  # runaway guard; streaming avoids a byte-size cap
MAX_BUFFERED_OUTPUT = 16_000_000  # only used by injected test executors


async def _collect_live(
    cmd: list[str],
    *,
    executor,
    timeout: float,
    on_line,
) -> SubprocessResult:
    """Stream stdout lines for the real runner; buffer only for injected fakes."""
    if executor is run_command:
        return await stream_command(
            cmd, on_line=on_line, timeout=timeout, max_lines=MAX_LIVE_LINES
        )
    result = await executor(cmd, timeout=timeout, max_output=MAX_BUFFERED_OUTPUT)
    for line in result.stdout.splitlines():
        on_line(line)
    return result


def _collection_failure(result: SubprocessResult, timeout: float) -> str:
    """Describe a failed ``log show`` run with real diagnostics.

    A bare ``"Unified Log collection failed: "`` is useless in a forensic
    report, so always include the reason the runner reported failure: timeout,
    exit code, tool error text, or stderr.
    """
    if result.timed_out:
        detail = f"timed out after {timeout:g}s"
    elif result.error:
        detail = result.error
    elif result.stderr.strip():
        detail = result.stderr.strip()
    elif result.exit_code is not None:
        detail = f"exit code {result.exit_code}"
    else:
        detail = "no output and no exit status"
    duration = f" ({result.duration_seconds:.1f}s elapsed)"
    return f"Unified Log collection failed: {detail}{duration}"


def _native_timestamp(value: object) -> str:
    """Convert a native ``log show`` timestamp to ISO-8601 UTC.

    Native format: ``"2026-11-29 22:59:42.524107+0330"`` (may omit fractions).
    """
    text = str(value or "").strip()
    if not text:
        return _utc_now()
    for fmt in ("%Y-%m-%d %H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S%z"):
        try:
            return datetime.strptime(text, fmt).astimezone(UTC).isoformat()
        except ValueError:
            continue
    return text  # keep unparseable values rather than dropping the record


def _infer_event_type(
    process: str | None,
    subsystem: str | None,
    message: str,
    *,
    message_type: str | None = None,
    event_type: str | None = None,
) -> str:
    """Map a native log entry to a normalized type for detections.

    The earlier classifier used bare substring matches (any "tcc" subsystem
    was a TCC *change*, any "crash" word was a crash), which flooded reports
    with false positives from routine TCC access checks and ordinary log
    chatter. Classification now requires a subject AND a decisive action.
    """
    proc = (process or "").lower()
    sub = (subsystem or "").lower()
    msg = message.lower()
    native = (event_type or "").lower()

    # Error/Fault entries from ReportCrash are genuine crash records; a mere
    # mention of the word "crash" in unrelated text is not.
    if proc in {"reportcrash", "crashreporter"} or native == "crash":
        return "crash"
    if "abnormal termination" in msg or " did crash" in msg or "process crashed" in msg:
        return "crash"

    auth_failure_phrases = (
        "authentication failure",
        "authentication failed",
        "auth failure",
        "failed password",
        "invalid user",
        "authentication error",
    )
    if any(p in msg for p in auth_failure_phrases) and "success" not in msg:
        return "auth_failure"

    # TCC emits REQUEST/REPLY lines for every access check. Only an explicit
    # modification is a change worth reporting.
    if sub == "com.apple.tcc" or "tccd" in proc:
        # Debug dumps of access state ("granted=true", "last_modified=...")
        # are reads, not policy changes. A change must be an explicit action,
        # never a field name inside a REPLY/RECV payload.
        if re.match(r"^\s*(REPLY_MSG|RECV|REQUEST|REPLY)\b", msg):
            return "log_entry"
        if re.search(r"\b(modify|modified|reset|updated|changed|deleted)\b", msg):
            return "tcc_change"
        return "log_entry"

    if "xprotect" in msg and re.search(
        r"(remediat|detect|quarantin|update|blocked|remov)\w*", msg
    ):
        return "xprotect_event"
    if "gatekeeper" in msg and re.search(
        r"(blocked|allowed|denied|assessed|rejected)", msg
    ):
        return "gatekeeper_event"
    if ("systemextension" in sub or "system extension" in msg) and re.search(
        r"(approv|reject|load|unload|install|remov)\w*", msg
    ):
        return "system_extension_event"

    # launchd generates constant job chatter. Only actual activations count;
    # "service inactive: com.x" is a deactivation, not an unexpected start.
    if proc == "launchd":
        if re.search(r"\b(inactive|stopped|exited|killed)\b", msg):
            return "log_entry"
        if re.search(r"\b(started|spawned|launched|launching)\b", msg):
            return "launchd"

    if proc == "sudo" and any(
        p in msg
        for p in ("session opened", "ran command", "command=", "user ", "sudo:")
    ):
        return "sudo"
    if proc == "sshd" and any(
        p in msg
        for p in ("accepted", "failed", "invalid user", "session opened", "session closed")
    ):
        return "ssh"

    return "log_entry"


def _record_from_native(entry: dict[str, Any]) -> LogRecord:
    """Map one native ``log show`` JSON object to a :class:`LogRecord`."""
    process_path = str(entry.get("processImagePath") or "")
    process = process_path.rsplit("/", 1)[-1] or None if process_path else None
    subsystem = entry.get("subsystem")
    message = str(entry.get("eventMessage") or entry.get("formatString") or "")
    pid = entry.get("processID")
    uid = entry.get("userID")
    message_type = entry.get("messageType")
    native_type = entry.get("eventType")
    return LogRecord(
        timestamp=_native_timestamp(entry.get("timestamp")),
        process=process,
        pid=int(pid) if isinstance(pid, (int, float)) else None,
        subsystem=str(subsystem) if subsystem else None,
        category=str(entry.get("category")) if entry.get("category") else None,
        event_type=_infer_event_type(
            process,
            str(subsystem or ""),
            message,
            message_type=str(message_type or ""),
            event_type=str(native_type or ""),
        ),
        message=message,
        uid=int(uid) if isinstance(uid, (int, float)) else None,
        process_path=process_path or None,
        message_type=str(message_type) if message_type else None,
        source="unified_log",
    )


_NATIVE_KEYS = {
    "eventMessage",
    "processImagePath",
    "processID",
    "userID",
    "formatString",
    "machTimestamp",
    "eventType",
    "messageType",
}


def _parse_output_line(line: str) -> LogRecord | None:
    """Parse one ndjson line into a record, or None for noise/truncation."""
    line = line.strip()
    if not line:
        return None
    try:
        entry = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return None
    if isinstance(entry, dict) and _NATIVE_KEYS.intersection(entry):
        return _record_from_native(entry)
    return parse_log_line(line)


def _parse_live_output(stdout: str) -> list[LogRecord]:
    """Parse live ``log show`` output into :class:`LogRecord`.

    Live collection uses ``--style ndjson`` (one native JSON object per line),
    which stays parseable even when the output cap cuts the stream mid-record.
    Also accepts a full JSON array (``--style json``) and synthetic JSONL for
    fixtures. Unparseable/truncated trailing lines are skipped, never turned
    into bogus message-only records.
    """
    text = stdout.strip()
    if not text:
        return []

    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        payload = None

    if isinstance(payload, list):
        return [
            _record_from_native(entry) for entry in payload if isinstance(entry, dict)
        ]
    if isinstance(payload, dict):
        return [_record_from_native(payload)]

    records: list[LogRecord] = []
    for line in text.splitlines():
        record = _parse_output_line(line)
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
    last: str | None = None,
    process: str | None = None,
    subsystem: str | None = None,
    event_types: list[str] | None = None,
    custom_predicate: str | None = None,
    limit: int | None = None,
    timeout: float = 240.0,
    debug: bool = False,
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
                raw_record_count=len(parsed),
            )
    else:
        tools_used.append("log")
        # An unbounded `log show` scans the whole store and stalls until the
        # timeout, yielding nothing. Defaults to a bounded recent window.
        window = last or ("5m" if start_time is None and end_time is None else None)
        cmd = _build_log_show_command(
            start_time=start_time,
            end_time=end_time,
            last=window,
            process=process,
            subsystem=subsystem,
            event_types=event_types,
            custom_predicate=custom_predicate,
            limit=limit,
            debug=debug,
        )
        # Parse each ndjson line as it arrives. There is no byte-size buffer
        # that could silently cut a large Debug-inclusive snapshot short.
        parsed: list[LogRecord] = []

        def _on_line(line: str) -> None:
            record = _parse_output_line(line)
            if record is not None:
                parsed.append(record)

        result = await _collect_live(
            cmd, executor=executor, timeout=timeout, on_line=_on_line
        )
        records = parsed
        if not result.succeeded:
            # Preserve any records that were streamed before the failure.
            errors.append(_collection_failure(result, timeout))
            gaps.append("unified_log")

        # Hitting the runaway line guard means the snapshot is incomplete.
        if result.output_truncated:
            gaps.append("unified_log_truncated")
            errors.append(
                "Unified Log output exceeded the record cap; "
                "some records were not collected"
            )

    live = not fixture_dir
    # `custom_predicate` is a native NSPredicate for live collection (already
    # applied by `log show`). Applying it again as a Python regex dropped all
    # records whenever the two syntaxes differed.
    records, filtered_out = filter_records(
        records,
        start_time=start_time,
        end_time=end_time,
        process=process,
        subsystem=subsystem,
        event_types=event_types,
        custom_predicate=None if live else custom_predicate,
        limit=limit,
    )

    return LogHunterOutcome(
        records=records,
        gaps=gaps,
        errors=errors,
        tools_used=tools_used,
        filtered_out=filtered_out,
        warnings=([f"collection window limited to {window}"] if live and window else []),
        window=window if live else None,
        level="info+debug" if debug else "info",
        raw_record_count=len(records) + filtered_out,
        output_truncated=(result.output_truncated if live else False),
        duration_seconds=(result.duration_seconds if live else 0.0),
    )
