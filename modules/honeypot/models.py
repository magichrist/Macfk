"""Internal data models for the Honeypot watcher.

These carry watcher output between the collector, normalizer and detection
stages. They never replace the shared ``core.contracts`` models.

``pid`` is always a **real process ID**. fs_usage only reports a thread ID, so
``pid`` stays None and the printed value is kept in ``thread_id``. A thread ID
is never presented as a PID.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class FileAccessEvent(BaseModel):
    """One observed access to the watched path."""

    timestamp: str = Field(..., description="UTC time the event was observed")
    native_timestamp: str | None = Field(
        None, description="Timestamp exactly as printed by fs_usage"
    )
    operation: str = Field(..., description="fs_usage syscall/operation name")
    path: str = Field(..., description="Watched path the event resolved to")
    process: str | None = Field(None, description="Process that caused the event")
    pid: int | None = Field(None, description="Real process ID, never a thread ID")
    thread_id: int | None = Field(None, description="Thread ID from fs_usage, never stored in pid")
    fd: str | None = Field(None, description="File descriptor resolved to the path")
    detail: str = Field("", description="Remaining raw fs_usage fields")


class HoneypotOutcome(BaseModel):
    """Result of one honeypot watch session."""

    events: list[FileAccessEvent] = Field(default_factory=list)
    alarms_written: int = Field(0, description="Alarm lines appended to the log")
    alarm_log: str = Field("", description="Alarm log path used for this run")
    gaps: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    tools_used: list[str] = Field(default_factory=list)
    lines_seen: int = Field(0, description="All lines received from fs_usage")
    lines_parsed: int = Field(0, description="Lines that parsed into an operation")
    lines_op_match: int = Field(0, description="Parsed lines with an alarm-worthy operation")
    lines_path_match: int = Field(0, description="Lines whose path matched the watched target")
    lines_excluded: int = Field(0, description="Lines dropped by the process exclusion filter")
    raw_sample: list[str] = Field(
        default_factory=list, description="Bounded sample of raw lines for diagnosis"
    )
    unparsed_lines: int = Field(0, description="fs_usage lines that could not be parsed")
    duplicates_suppressed: int = Field(
        0, description="Repeated identical alarms collapsed within the dedupe window"
    )
    duration_seconds: float = Field(0.0, description="Watch wall time")
    stop_reason: str = Field("unknown", description="Why the watch ended")
