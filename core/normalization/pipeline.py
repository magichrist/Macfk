"""Normalization pipeline (First.md §5.2, §6).

Converts raw collector output into the shared ``Observation`` and ``Event``
models from :mod:`core.contracts`. All timestamps are UTC; original
timezone/context is retained where the collector provides it. Process identity
always includes PID plus start time to account for PID reuse.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from core.contracts import Observation
from core.contracts.models import Event


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _new_id() -> str:
    return uuid4().hex


class NormalizationPipeline:
    """Normalize raw collector output into schema-conformant observations/events."""

    def normalize_observation(
        self,
        *,
        module_id: str,
        source: str,
        object_type: str,
        object_identifier: str,
        timestamp: str | None = None,
        attributes: dict[str, Any] | None = None,
        evidence_reference: str | None = None,
        observation_id: str | None = None,
    ) -> Observation:
        return Observation(
            observation_id=observation_id or _new_id(),
            module_id=module_id,
            source=source,
            timestamp=timestamp or _utc_now(),
            object_type=object_type,
            object_identifier=object_identifier,
            attributes=attributes or {},
            evidence_reference=evidence_reference,
        )

    def normalize_event(
        self,
        *,
        event_id: str | None = None,
        event_type: str,
        event_source: str,
        timestamp: str | None = None,
        process_identity: dict[str, Any] | None = None,
        user_identity: dict[str, Any] | None = None,
        object_identity: dict[str, Any] | None = None,
        raw_evidence_reference: str | None = None,
    ) -> Event:
        return Event(
            event_id=event_id or _new_id(),
            timestamp=timestamp or _utc_now(),
            event_type=event_type,
            process_identity=process_identity or {},
            user_identity=user_identity or {},
            object_identity=object_identity or {},
            event_source=event_source,
            raw_evidence_reference=raw_evidence_reference,
        )

    def normalize_process_identity(
        self,
        pid: int,
        *,
        name: str | None = None,
        path: str | None = None,
        uid: int | None = None,
        start_time: str | None = None,
    ) -> dict[str, Any]:
        """Build a process-identity dict including PID and start time (PID reuse)."""
        identity: dict[str, Any] = {"pid": int(pid)}
        if name is not None:
            identity["name"] = name
        if path is not None:
            identity["path"] = path
        if uid is not None:
            identity["uid"] = int(uid)
        if start_time is not None:
            identity["start_time"] = start_time
        return identity
