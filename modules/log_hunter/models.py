"""Internal data models for LogHunter.

These are module-internal models used to carry collector output between the
collector, normalizer, and detection stages. They never replace the shared
contracts in ``core.contracts`` (Observation, Finding, Event, ...).
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class LogRecord(BaseModel):
    """One parsed Unified Log entry."""

    timestamp: str = Field(..., description="UTC log entry timestamp")
    process: str | None = Field(None, description="Process that generated the entry")
    pid: int | None = Field(None, description="Process ID (subject to reuse)")
    process_start_time: str | None = Field(
        None, description="Process start time to disambiguate PID reuse"
    )
    subsystem: str | None = Field(None, description="OSLog subsystem")
    category: str | None = Field(None, description="Log category")
    event_type: str | None = Field(
        None, description="Normalized event type, e.g. auth, sudo, ssh, exec"
    )
    message: str = Field(..., description="Log message text")
    user: str | None = Field(None, description="User associated with the entry")
    uid: int | None = Field(None, description="User ID associated with the entry")
    process_path: str | None = Field(
        None, description="Full image path of the emitting process"
    )
    message_type: str | None = Field(
        None, description="Native log level (Default, Info, Debug, Error, Fault)"
    )
    source: str = Field("unified_log", description="Log source, e.g. unified_log")


class LogHunterOutcome(BaseModel):
    """Result of a LogHunter collection run."""

    records: list[LogRecord] = Field(default_factory=list)
    gaps: list = Field(default_factory=list)  # core.contracts.CollectionGap items
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    tools_used: list[str] = Field(default_factory=list)
    filtered_out: int = Field(0, description="Records removed by filters")
    window: str | None = Field(None, description="Time window used for collection")
    level: str = Field("info", description="Log levels collected (info / info+debug)")
    raw_record_count: int = Field(0, description="Records parsed before filtering")
    output_truncated: bool = Field(False, description="Capture hit the output cap")
    duration_seconds: float = Field(0.0, description="Collection wall time")
