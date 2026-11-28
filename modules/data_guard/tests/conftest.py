"""Synthetic fixtures for DataGuard tests (agent-08).

Nothing here depends on the developer's live Mac; every event stream is
synthetic so the collectors and detector can be exercised deterministically.
"""

from __future__ import annotations

import asyncio

from modules.data_guard.collectors import FileEvent


def make_event(
    event_id: str = "ev-1",
    event_type: str = "file_modified",
    pid: int = 1234,
    name: str = "EvilApp",
    path: str | None = "/private/tmp/EvilApp",
    file_path: str = "/Users/alice/Documents/notes.txt",
    target_path: str | None = None,
    size: int | None = 1024,
    extension: str = ".txt",
    bytes_transferred: int | None = None,
    timestamp: str = "2026-01-01T00:00:00+00:00",
    attributes: dict | None = None,
    user: str = "alice",
) -> FileEvent:
    """Build one synthetic :class:`FileEvent`."""
    return FileEvent(
        event_id=event_id,
        timestamp=timestamp,
        event_type=event_type,
        process={
            "pid": pid,
            "name": name,
            "path": path,
            "start_time": timestamp,
            "user": user,
        },
        file={"path": file_path, "size": size, "extension": extension},
        target_path=target_path,
        bytes_transferred=bytes_transferred,
        attributes=dict(attributes or {}),
    )


def make_events(count: int, **overrides) -> list[FileEvent]:
    """Build ``count`` synthetic events with unique ids."""
    return [make_event(event_id=f"ev-{i}", **overrides) for i in range(count)]


def run_async(coro):
    return asyncio.run(coro)
