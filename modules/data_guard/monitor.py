"""FSEvents-based file-event monitoring lifecycle (First.md §8.6, T-08-06).

The monitor owns a bounded asyncio queue and a single dispatch loop:

* ``start()`` / ``stop()`` are clean and idempotent.
* A full queue drops events and *reports the loss* instead of growing memory
  without bound (event-loss detection and reporting).
* ``stop()`` drains the queue then ends the dispatch loop — no leaked tasks.
* Restarting after stop works.

Real FSEvents delivery requires the native Endpoint Security component
(agent-09). Until then, events are ingested through :meth:`ingest`, which is
also the seam for synthetic events in tests and for the future native bridge.
FSEvents is directory-change notification, not complete file-access auditing;
it must not be described as recording every file access or modification.
"""

from __future__ import annotations

import asyncio
import collections
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

_LOSS_EVENT_MAX = 1000


def _utc_now() -> str:
    return datetime.now(tz=UTC).isoformat()


@dataclass
class MonitorStats:
    ingested: int = 0
    dispatched: int = 0
    dropped: int = 0


class FSEventsMonitor:
    """Bounded start/stoppable file-event monitor."""

    def __init__(self, maxsize: int = 1024):
        if maxsize < 1:
            raise ValueError("maxsize must be >= 1")
        self._maxsize = int(maxsize)
        self._queue: asyncio.Queue[dict[str, Any] | None] | None = None
        self._dispatch_task: asyncio.Task | None = None
        self._handlers: list[Callable[[dict[str, Any]], Any]] = []
        self._stats = MonitorStats()
        self._loss_events: collections.deque[dict[str, Any]] = collections.deque(
            maxlen=_LOSS_EVENT_MAX
        )

    # ------------------------------------------------------------------ subscription

    def subscribe(self, handler: Callable[[dict[str, Any]], Any]) -> None:
        """Register a handler for every ingested event."""
        self._handlers.append(handler)

    def unsubscribe(self, handler: Callable[[dict[str, Any]], Any]) -> bool:
        """Remove a previously registered handler. Returns True if removed."""
        try:
            self._handlers.remove(handler)
        except ValueError:
            return False
        return True

    @property
    def handler_count(self) -> int:
        return len(self._handlers)

    @property
    def maxsize(self) -> int:
        return self._maxsize

    # ------------------------------------------------------------------ lifecycle

    @property
    def is_running(self) -> bool:
        return self._dispatch_task is not None and not self._dispatch_task.done()

    async def start(self) -> None:
        """Start the dispatch loop. Idempotent."""
        if self.is_running:
            return
        self._queue = asyncio.Queue(maxsize=self._maxsize)
        self._dispatch_task = asyncio.create_task(self._dispatch())

    async def stop(self) -> None:
        """Stop the monitor after dispatching everything already ingested.

        Drains the bounded queue, sends a sentinel, waits for the dispatch
        task to finish, and drops all references so no task leaks.
        """
        task = self._dispatch_task
        queue = self._queue
        if task is None or queue is None:
            self._queue = None
            self._dispatch_task = None
            return
        await queue.join()
        await queue.put(None)
        await task
        self._queue = None
        self._dispatch_task = None

    # ------------------------------------------------------------------ ingestion

    def ingest(self, event: dict[str, Any]) -> bool:
        """Ingest one event without blocking.

        Returns True when enqueued, False when the queue is full and the event
        was dropped. Dropped events are counted and reported via
        :meth:`loss_report` — never silently swallowed.
        """
        queue = self._queue
        if queue is None:
            self._record_loss(event, reason="monitor_not_running")
            self._stats.dropped += 1
            return False
        try:
            queue.put_nowait(event)
        except asyncio.QueueFull:
            self._record_loss(event, reason="queue_full")
            self._stats.dropped += 1
            return False
        self._stats.ingested += 1
        return True

    def _record_loss(self, event: dict[str, Any], reason: str) -> None:
        self._loss_events.append(
            {
                "timestamp": _utc_now(),
                "reason": reason,
                "event_type": event.get("event_type"),
                "process": (event.get("process") or {}).get("name"),
            }
        )

    # ------------------------------------------------------------------ intake

    async def _dispatch(self) -> None:
        assert self._queue is not None
        queue = self._queue
        while True:
            event = await queue.get()
            try:
                if event is None:
                    return
                handlers = list(self._handlers)
                for handler in handlers:
                    try:
                        outcome = handler(event)
                        if asyncio.iscoroutine(outcome):
                            await outcome
                        self._stats.dispatched += 1
                    except Exception:
                        pass
            finally:
                queue.task_done()

    # ------------------------------------------------------------------ reports

    def stats(self) -> dict[str, Any]:
        return {
            "ingested": self._stats.ingested,
            "dispatched": self._stats.dispatched,
            "dropped": self._stats.dropped,
            "queue_size": self._queue.qsize() if self._queue is not None else 0,
            "maxsize": self._maxsize,
            "is_running": self.is_running,
        }

    def loss_report(self) -> dict[str, Any]:
        """Event-loss report: counts plus the most recent loss events."""
        return {
            "dropped": self._stats.dropped,
            "loss_events": list(self._loss_events),
            "loss_event_count": len(self._loss_events),
        }
