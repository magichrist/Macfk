"""DataGuard file-event collectors (First.md Module 14, T-08-04).

Pure functions over synthetic or live file-event streams. Each collector
emits standardized :class:`core.contracts.Observation` records; nothing is
blocked, killed, or modified on the host. Bounded by design: callers should
pass already-bounded event lists (see :mod:`modules.data_guard.monitor`).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.contracts import Observation

FILE_MODIFIED = "file_modified"
FILE_RENAMED = "file_renamed"
FILE_DELETED = "file_deleted"
ARCHIVE_CREATED = "archive_created"
NETWORK_TRANSFER = "network_transfer"
BACKUP_CONFIG_CHANGED = "backup_config_changed"
EXTERNAL_STORAGE_CONNECTED = "external_storage_connected"
SENSITIVE_DIRECTORY_ACCESS = "sensitive_directory_access"

_ALL_EVENT_TYPES = (
    FILE_MODIFIED,
    FILE_RENAMED,
    FILE_DELETED,
    ARCHIVE_CREATED,
    NETWORK_TRANSFER,
    BACKUP_CONFIG_CHANGED,
    EXTERNAL_STORAGE_CONNECTED,
    SENSITIVE_DIRECTORY_ACCESS,
)


def _utc_now() -> str:
    return datetime.now(tz=UTC).isoformat()


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return datetime.now(tz=UTC)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return datetime.now(tz=UTC)


def _new_id() -> str:
    return uuid.uuid4().hex


@dataclass
class FileEvent:
    """A single file/system event ingested by DataGuard.

    Fields mirror the normalized :class:`core.contracts.Event` shape so the
    native Endpoint Security bridge (agent-09) can emit the same schema later.
    """

    event_id: str
    timestamp: str
    event_type: str
    process: dict[str, Any] = field(default_factory=dict)
    file: dict[str, Any] = field(default_factory=dict)
    target_path: str | None = None
    bytes_transferred: int | None = None
    attributes: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.event_id:
            self.event_id = _new_id()
        if not self.timestamp:
            self.timestamp = _utc_now()


def event_to_observation(
    event: FileEvent, module_id: str = "data_guard"
) -> Observation:
    """Turn one raw event into a standardized observation."""
    return Observation(
        observation_id=_new_id(),
        module_id=module_id,
        source=event.event_type,
        timestamp=event.timestamp,
        object_type="file_event",
        object_identifier=str((event.file or {}).get("path") or event.event_id),
        attributes={
            "event_id": event.event_id,
            "event_type": event.event_type,
            "process": dict(event.process),
            "file": dict(event.file),
            "target_path": event.target_path,
            "bytes_transferred": event.bytes_transferred,
            **event.attributes,
        },
    )


def _process_key(event: FileEvent) -> str:
    process = event.process or {}
    return f"{process.get('pid', '?')}:{process.get('name', 'unknown')}"


def _process_identity(event: FileEvent) -> dict[str, Any]:
    process = event.process or {}
    return {
        "pid": process.get("pid"),
        "name": process.get("name"),
        "path": process.get("path"),
        "start_time": process.get("start_time"),
        "user": process.get("user"),
    }


def _window_bounds(events: list[FileEvent]) -> tuple[datetime, datetime]:
    if not events:
        now = datetime.now(tz=UTC)
        return now, now
    times = [_parse_timestamp(e.timestamp) for e in events]
    return min(times), max(times)


# ------------------------------------------------------------------ collectors


def collect_modifications(
    events: list[FileEvent], window_seconds: float = 60.0
) -> list[Observation]:
    """Rapid file-modification indicators, grouped by process."""
    by_process: dict[str, list[FileEvent]] = {}
    for event in events:
        if event.event_type == FILE_MODIFIED:
            by_process.setdefault(_process_key(event), []).append(event)

    observations: list[Observation] = []
    period_start, period_end = _window_bounds(events)
    for process_key, proc_events in sorted(by_process.items()):
        files = [(e.file or {}).get("path", e.event_id) for e in proc_events]
        duration_minutes = max(
            (period_end - period_start).total_seconds() / 60.0, 0.001
        )
        rate = len(proc_events) / duration_minutes
        observations.append(
            Observation(
                observation_id=_new_id(),
                module_id="data_guard",
                source="file_modification_collector",
                timestamp=period_end.isoformat(),
                object_type="file_modification_summary",
                object_identifier=process_key,
                attributes={
                    "process": _process_identity(proc_events[0]),
                    "process_key": process_key,
                    "modifications_count": len(proc_events),
                    "modifications_per_minute": round(rate, 2),
                    "window_seconds": window_seconds,
                    "files": files,
                    "period_start": period_start.isoformat(),
                    "period_end": period_end.isoformat(),
                },
            )
        )
    return observations


def collect_renames(
    events: list[FileEvent], window_seconds: float = 60.0
) -> list[Observation]:
    """Unusual file-renaming indicators (mass rename / extension change)."""
    by_process: dict[str, list[FileEvent]] = {}
    for event in events:
        if event.event_type == FILE_RENAMED:
            by_process.setdefault(_process_key(event), []).append(event)

    observations: list[Observation] = []
    period_start, period_end = _window_bounds(events)
    for process_key, proc_events in sorted(by_process.items()):
        extension_changes: list[dict[str, str]] = []
        for event in proc_events:
            source = str((event.file or {}).get("path", ""))
            target = str(event.target_path or "")
            if source and target:
                source_ext = Path(source).suffix.lower()
                target_ext = Path(target).suffix.lower()
                if source_ext != target_ext:
                    extension_changes.append({"source": source, "target": target})
        duration_minutes = max(
            (period_end - period_start).total_seconds() / 60.0, 0.001
        )
        rate = len(proc_events) / duration_minutes
        observations.append(
            Observation(
                observation_id=_new_id(),
                module_id="data_guard",
                source="file_rename_collector",
                timestamp=period_end.isoformat(),
                object_type="file_rename_summary",
                object_identifier=process_key,
                attributes={
                    "process": _process_identity(proc_events[0]),
                    "process_key": process_key,
                    "renames_count": len(proc_events),
                    "renames_per_minute": round(rate, 2),
                    "window_seconds": window_seconds,
                    "extension_changes": extension_changes,
                    "period_start": period_start.isoformat(),
                    "period_end": period_end.isoformat(),
                },
            )
        )
    return observations


def collect_deletions(
    events: list[FileEvent], window_seconds: float = 60.0
) -> list[Observation]:
    """Mass file-deletion indicators, grouped by process."""
    by_process: dict[str, list[FileEvent]] = {}
    for event in events:
        if event.event_type == FILE_DELETED:
            by_process.setdefault(_process_key(event), []).append(event)

    observations: list[Observation] = []
    period_start, period_end = _window_bounds(events)
    for process_key, proc_events in sorted(by_process.items()):
        files = [(e.file or {}).get("path", e.event_id) for e in proc_events]
        duration_minutes = max(
            (period_end - period_start).total_seconds() / 60.0, 0.001
        )
        rate = len(proc_events) / duration_minutes
        observations.append(
            Observation(
                observation_id=_new_id(),
                module_id="data_guard",
                source="file_deletion_collector",
                timestamp=period_end.isoformat(),
                object_type="file_deletion_summary",
                object_identifier=process_key,
                attributes={
                    "process": _process_identity(proc_events[0]),
                    "process_key": process_key,
                    "deletions_count": len(proc_events),
                    "deletions_per_minute": round(rate, 2),
                    "window_seconds": window_seconds,
                    "files": files,
                    "period_start": period_start.isoformat(),
                    "period_end": period_end.isoformat(),
                },
            )
        )
    return observations


def collect_archives(
    events: list[FileEvent], window_seconds: float = 60.0
) -> list[Observation]:
    """Archive creation indicators (possible staging before exfiltration)."""
    archive_events = [e for e in events if e.event_type == ARCHIVE_CREATED]
    period_start, period_end = _window_bounds(events)
    archives = [
        {
            "path": (e.file or {}).get("path", e.event_id),
            "size": (e.file or {}).get("size"),
            "process": _process_identity(e),
        }
        for e in archive_events
    ]
    duration_minutes = max((period_end - period_start).total_seconds() / 60.0, 0.001)
    return [
        Observation(
            observation_id=_new_id(),
            module_id="data_guard",
            source="archive_creation_collector",
            timestamp=period_end.isoformat(),
            object_type="archive_creation_summary",
            object_identifier="archives",
            attributes={
                "archives": archives,
                "archives_count": len(archives),
                "archives_per_minute": round(len(archives) / duration_minutes, 2),
                "window_seconds": window_seconds,
                "period_start": period_start.isoformat(),
                "period_end": period_end.isoformat(),
            },
        )
    ]


def collect_transfers(
    events: list[FileEvent], window_seconds: float = 60.0
) -> list[Observation]:
    """Large outbound transfer indicators (network transfer events)."""
    transfer_events = [e for e in events if e.event_type == NETWORK_TRANSFER]
    period_start, period_end = _window_bounds(events)
    total_bytes = sum(int(e.bytes_transferred or 0) for e in transfer_events)
    destinations: list[str] = []
    for event in transfer_events:
        dest = (event.file or {}).get("path") or event.attributes.get("destination")
        if dest and dest not in destinations:
            destinations.append(dest)
    return [
        Observation(
            observation_id=_new_id(),
            module_id="data_guard",
            source="network_transfer_collector",
            timestamp=period_end.isoformat(),
            object_type="network_transfer_summary",
            object_identifier="outbound_transfers",
            attributes={
                "transfers": len(transfer_events),
                "bytes_transferred": total_bytes,
                "destinations": destinations,
                "window_seconds": window_seconds,
                "period_start": period_start.isoformat(),
                "period_end": period_end.isoformat(),
            },
        )
    ]


def collect_backup_config(events: list[FileEvent]) -> list[Observation]:
    """Backup configuration change indicators (Time Machine / backup config)."""
    observations: list[Observation] = []
    for event in events:
        if event.event_type != BACKUP_CONFIG_CHANGED:
            continue
        observations.append(
            Observation(
                observation_id=_new_id(),
                module_id="data_guard",
                source="backup_config_collector",
                timestamp=event.timestamp,
                object_type="backup_config_change",
                object_identifier=_event_object_identifier(event),
                attributes={
                    "process": _process_identity(event),
                    "file": dict(event.file),
                    "target_path": event.target_path,
                },
            )
        )
    return observations


def _event_object_identifier(event: FileEvent) -> str:
    """Stable observation identifier: file path, falling back to the event id."""
    return str((event.file or {}).get("path") or event.event_id)


def collect_external_storage(events: list[FileEvent]) -> list[Observation]:
    """External storage connection indicators."""
    observations: list[Observation] = []
    for event in events:
        if event.event_type != EXTERNAL_STORAGE_CONNECTED:
            continue
        observations.append(
            Observation(
                observation_id=_new_id(),
                module_id="data_guard",
                source="external_storage_collector",
                timestamp=event.timestamp,
                object_type="external_storage_event",
                object_identifier=_event_object_identifier(event),
                attributes={
                    "process": _process_identity(event),
                    "file": dict(event.file),
                },
            )
        )
    return observations


def collect_sensitive_dir_access(
    events: list[FileEvent], sensitive_dirs: list[str] | None = None
) -> list[Observation]:
    """Sensitive-directory access telemetry."""
    dirs = [str(d) for d in (sensitive_dirs or [])]
    observations: list[Observation] = []
    for event in events:
        if event.event_type != SENSITIVE_DIRECTORY_ACCESS:
            continue
        file_path = str((event.file or {}).get("path", ""))
        matched = [d for d in dirs if file_path.startswith(d)] if dirs else []
        observations.append(
            Observation(
                observation_id=_new_id(),
                module_id="data_guard",
                source="sensitive_directory_collector",
                timestamp=event.timestamp,
                object_type="sensitive_directory_access",
                object_identifier=file_path,
                attributes={
                    "process": _process_identity(event),
                    "file": dict(event.file),
                    "matched_sensitive_dirs": matched,
                },
            )
        )
    return observations


def collect_process_file_relationships(events: list[FileEvent]) -> list[Observation]:
    """Process<->file relationship telemetry for every file event."""
    observations: list[Observation] = []
    for event in events:
        observations.append(
            Observation(
                observation_id=_new_id(),
                module_id="data_guard",
                source="process_file_relationship_collector",
                timestamp=event.timestamp,
                object_type="process_file_relationship",
                object_identifier=_event_object_identifier(event),
                attributes={
                    "event_id": event.event_id,
                    "event_type": event.event_type,
                    "process": _process_identity(event),
                    "file": dict(event.file),
                    "target_path": event.target_path,
                },
            )
        )
    return observations


def collect_all(
    events: list[FileEvent],
    window_seconds: float = 60.0,
    sensitive_dirs: list[str] | None = None,
) -> list[Observation]:
    """Run every collector over ``events`` and return the combined observations.

    Raw events are recorded as observations alongside per-indicator summaries,
    so raw evidence and derived summaries remain separate.
    """
    observations: list[Observation] = [event_to_observation(event) for event in events]
    observations.extend(collect_modifications(events, window_seconds))
    observations.extend(collect_renames(events, window_seconds))
    observations.extend(collect_deletions(events, window_seconds))
    observations.extend(collect_archives(events, window_seconds))
    observations.extend(collect_transfers(events, window_seconds))
    observations.extend(collect_backup_config(events))
    observations.extend(collect_external_storage(events))
    observations.extend(
        collect_sensitive_dir_access(events, sensitive_dirs=sensitive_dirs)
    )
    observations.extend(collect_process_file_relationships(events))
    return observations
