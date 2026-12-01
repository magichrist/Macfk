"""Findings for Honeypot access alarms.

Every alarm is a factual observation: a process performed a named filesystem
operation on the watched path. Severity reflects how intrusive the operation
is; it is not a verdict about the process.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from core.contracts import Confidence, Finding, Severity

MODULE_ID = "honeypot"

HIGH_OPS = frozenset({"write", "write_nocancel", "unlink", "rename", "chmod", "chown"})
MEDIUM_OPS = frozenset(
    {
        "open",
        "openat",
        "open_nocancel",
        "read",
        "read_nocancel",
        "execve",
        "symlink",
        "mkdir",
        "rmdir",
    }
)


def severity_for(operation: str) -> Severity:
    if operation in HIGH_OPS:
        return Severity.HIGH
    if operation in MEDIUM_OPS:
        return Severity.MEDIUM
    return Severity.LOW


def finding_from_observation(
    observation: dict[str, Any], path: str, confidence: Confidence = Confidence.HIGH
) -> Finding:
    attributes = observation.get("attributes") or {}
    operation = str(attributes.get("operation") or "access")
    process = attributes.get("process") or "unknown"
    pid = attributes.get("pid")
    thread_id = attributes.get("thread_id")
    when = str(observation.get("timestamp") or "")
    # fs_usage prints a thread ID, not a PID. Label it truthfully.
    actor = (
        f" (PID {pid})"
        if pid is not None
        else (f" (thread {thread_id})" if thread_id is not None else "")
    )
    description = (
        f"{operation} on honeypot path {path} by process {process}"
        + actor
        + (f" at {when}" if when else "")
        + ". The access was observed in realtime and written to the alarm log; "
        "fs_usage is a sampling source and cannot prove every read was seen."
    )
    return Finding(
        finding_id=uuid4().hex,
        rule_id="MAC-HONEY-FILE-ACCESS",
        module_id=MODULE_ID,
        title=f"Honeypot access: {operation}",
        description=description,
        severity=severity_for(operation),
        confidence=confidence,
        status="new",
        first_seen=when or datetime.now(UTC).isoformat(),
        last_seen=when or datetime.now(UTC).isoformat(),
        related_observations=[str(observation["observation_id"])],
        evidence_references=[
            str(observation["evidence_reference"])
        ]
        if observation.get("evidence_reference")
        else [],
        explanation=description,
        recommended_actions=[
            "Identify the owning process and verify the access was expected",
            "Correlate the alarm with other activity at the same timestamp",
        ],
        references=["https://developer.apple.com/library/archive/documentation/Darwin/Reference/ManPages/man1/fs_usage.1.html"],
    )
