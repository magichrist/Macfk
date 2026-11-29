"""Normalize raw LogHunter collection into shared observations.

Log entries are normalized into :class:`core.contracts.Observation` objects of
``object_type="log_event"``. The observation attributes mirror the shared
:class:`core.contracts.Event` schema, including ``process_identity`` with PID
plus process start time to account for PID reuse (First.md §6.1 / §5.2).
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from core.contracts import Observation
from core.contracts.models import Event

from .models import LogHunterOutcome, LogRecord

MODULE_ID = "log_hunter"


def _new_id() -> str:
    return uuid4().hex


def _event_attributes(record: LogRecord) -> dict[str, Any]:
    """Build Event-shaped attributes for one log record.

    Includes ``process_identity`` (pid + start_time) per First.md §6.1 so the
    timeline can disambiguate PID reuse.
    """
    process_identity: dict[str, Any] = {}
    if record.pid is not None:
        process_identity["pid"] = int(record.pid)
    if record.process:
        process_identity["name"] = record.process
    if getattr(record, "process_path", None):
        process_identity["path"] = record.process_path
    if record.process_start_time:
        process_identity["start_time"] = record.process_start_time

    user_identity: dict[str, Any] = {}
    if record.uid is not None:
        user_identity["uid"] = int(record.uid)
    if record.user:
        user_identity["username"] = record.user

    object_identity: dict[str, Any] = {}
    if record.subsystem:
        object_identity["subsystem"] = record.subsystem
    if record.category:
        object_identity["category"] = record.category

    return {
        "event_type": record.event_type or "log_entry",
        "timestamp": record.timestamp,
        "process_identity": process_identity,
        "user_identity": user_identity,
        "object_identity": object_identity,
        "event_source": record.source,
        "message": record.message,
        "pid": record.pid,
        "subsystem": record.subsystem,
        "category": record.category,
        "process": record.process,
        "process_path": getattr(record, "process_path", None),
        "message_type": getattr(record, "message_type", None),
        "user": record.user,
        "uid": record.uid,
    }


def normalize_record(record: LogRecord, module_id: str = MODULE_ID) -> dict[str, Any]:
    """Turn one :class:`LogRecord` into an observation dict."""
    evidence_reference = f"{module_id}:unified_log:{record.event_type or 'log_event'}"
    if record.pid is not None:
        evidence_reference += f":pid{record.pid}"
    return {
        "observation_id": _new_id(),
        "module_id": module_id,
        "source": record.source,
        "timestamp": record.timestamp,
        "object_type": "log_event",
        "object_identifier": f"{record.event_type or 'log_event'}:{record.pid or 'unknown'}:{record.timestamp}",
        "attributes": _event_attributes(record),
        "evidence_reference": evidence_reference,
    }


def normalize_outcome(
    outcome: LogHunterOutcome, module_id: str = MODULE_ID
) -> list[dict[str, Any]]:
    """Normalize a full :class:`LogHunterOutcome` into observation dicts."""
    return [normalize_record(record, module_id=module_id) for record in outcome.records]


def observation_to_model(observation: dict[str, Any]) -> Observation:
    return Observation(**observation)


def record_to_event(record: LogRecord) -> Event:
    """Convert one :class:`LogRecord` into a shared :class:`Event` model.

    Used by the event bus / timeline consumers. Process identity always
    includes PID and start time where available.
    """
    return Event(
        event_id=_new_id(),
        timestamp=record.timestamp,
        event_type=record.event_type or "log_entry",
        process_identity={
            key: value
            for key, value in {
                "pid": record.pid,
                "name": record.process,
                "path": None,
                "uid": record.uid,
                "start_time": record.process_start_time,
            }.items()
            if value is not None
        },
        user_identity={}
        if not record.user and record.uid is None
        else {
            key: value
            for key, value in {"uid": record.uid, "username": record.user}.items()
            if value is not None
        },
        object_identity={}
        if not record.subsystem and not record.category
        else {
            key: value
            for key, value in {
                "subsystem": record.subsystem,
                "category": record.category,
            }.items()
            if value
        },
        event_source=record.source,
        raw_evidence_reference=f"unified_log:{record.event_type or 'log_event'}",
    )
