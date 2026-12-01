"""Normalize honeypot access events into shared observations."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from core.contracts import Observation

from .models import FileAccessEvent

MODULE_ID = "honeypot"


def normalize_event(event: FileAccessEvent, module_id: str = MODULE_ID) -> dict[str, Any]:
    identity: dict[str, Any] = {}
    if event.process:
        identity["name"] = event.process
    # fs_usage reports a thread ID, never a PID. Keep them in distinct fields.
    if event.pid is not None:
        identity["pid"] = event.pid
    if event.thread_id is not None:
        identity["thread_id"] = event.thread_id

    return {
        "observation_id": uuid4().hex,
        "module_id": module_id,
        "source": "fs_usage",
        "timestamp": event.timestamp,
        "object_type": "file_access",
        "object_identifier": f"{event.operation}:{event.path}",
        "attributes": {
            "event_type": event.operation,
            "timestamp": event.timestamp,
            "native_timestamp": event.native_timestamp,
            "process_identity": identity,
            "object_identity": {"path": event.path},
            "event_source": "fs_usage",
            "operation": event.operation,
            "path": event.path,
            "process": event.process,
            "pid": event.pid,
            "thread_id": event.thread_id,
            "fd": event.fd,
            "detail": event.detail,
        },
        "evidence_reference": (
            f"{module_id}:fs_usage:{event.operation}:"
            f"thread{event.thread_id or 'unknown'}"
        ),
    }


def normalize_events(
    events: list[FileAccessEvent], module_id: str = MODULE_ID
) -> list[dict[str, Any]]:
    return [normalize_event(event, module_id=module_id) for event in events]


def observation_to_model(observation: dict[str, Any]) -> Observation:
    return Observation(**observation)
