"""Event bus with bounded queues (First.md §4, §5.2).

Publishers post typed events; subscribers receive the event types they
interest themselves in. The internal queue is bounded, so a slow subscriber
applies backpressure to publishers instead of letting memory grow
unbounded. One subscriber raising never stops the bus or the other
subscribers.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

Handler = Callable[["BusEvent"], Any]


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class BusEvent:
    """A typed event on the bus."""

    type: str
    payload: dict[str, Any] | None = None
    source: str | None = None
    event_id: str = field(default_factory=lambda: uuid4().hex)
    timestamp: str = field(default_factory=_utc_now)


class EventBus:
    """Typed publish/subscribe event bus with a bounded internal queue."""

    def __init__(self, maxsize: int = 1024):
        if maxsize < 1:
            raise ValueError("maxsize must be >= 1")
        self._maxsize = int(maxsize)
        self._queue: asyncio.Queue[BusEvent | None] | None = None
        self._dispatch_task: asyncio.Task | None = None
        self._subscribers: dict[str, list[Handler]] = {}
        self._handler_errors: list[tuple[str, Handler, BaseException]] = []

    # ------------------------------------------------------------------ subscription

    def subscribe(self, event_type: str, handler: Handler) -> None:
        """Subscribe ``handler`` to ``event_type``.

        Use ``"*"`` to receive every event. Handlers may be sync functions or
        async coroutine functions.
        """
        self._subscribers.setdefault(event_type, []).append(handler)

    def unsubscribe(self, event_type: str, handler: Handler) -> bool:
        """Remove a previously registered handler. Returns True if removed."""
        handlers = self._subscribers.get(event_type)
        if handlers is None:
            return False
        try:
            handlers.remove(handler)
        except ValueError:
            return False
        if not handlers:
            del self._subscribers[event_type]
        return True

    def subscriber_count(self, event_type: str | None = None) -> int:
        if event_type is None:
            return sum(len(h) for h in self._subscribers.values())
        return len(self._subscribers.get(event_type, []))

    # ------------------------------------------------------------------ lifecycle

    def _ensure_queue(self) -> asyncio.Queue[BusEvent | None]:
        if self._queue is None:
            self._queue = asyncio.Queue(maxsize=self._maxsize)
        return self._queue

    async def start(self) -> None:
        """Start the dispatch loop. Idempotent."""
        if self._dispatch_task is not None:
            return
        self._ensure_queue()
        self._dispatch_task = asyncio.create_task(self._dispatch())

    async def stop(self) -> None:
        """Stop the dispatch loop after dispatching everything already published."""
        task = self._dispatch_task
        queue = self._queue
        if task is None:
            self._queue = None
            return
        if queue is not None:
            await queue.join()  # every published event has been dispatched
            await queue.put(None)  # sentinel; dispatch consumes it and exits
        await task
        self._dispatch_task = None

    async def _dispatch(self) -> None:
        assert self._queue is not None
        while True:
            event = await self._queue.get()
            try:
                if event is None:
                    return
                handlers = list(self._subscribers.get(event.type, [])) + list(
                    self._subscribers.get("*", [])
                )
                for handler in handlers:
                    try:
                        outcome = handler(event)
                        if asyncio.iscoroutine(outcome):
                            await outcome
                    except Exception as exc:
                        self._handler_errors.append((event.type, handler, exc))
            finally:
                self._queue.task_done()

    # ------------------------------------------------------------------ publishing

    async def publish(self, event: BusEvent) -> None:
        """Publish ``event``.

        Awaits when the bounded queue is full — this *is* the backpressure
        mechanism: a slow subscriber slows publishers instead of dropping
        events or growing memory without bound.
        """
        if self._queue is None:
            self._ensure_queue()
        await self._queue.put(event)

    def publish_nowait(self, event: BusEvent) -> None:
        """Publish without blocking; raises ``asyncio.QueueFull`` when full."""
        if self._queue is None:
            self._ensure_queue()
        self._queue.put_nowait(event)

    async def publish_event(
        self,
        type: str,
        payload: dict[str, Any] | None = None,
        source: str | None = None,
    ) -> BusEvent:
        """Build and publish a :class:`BusEvent`, returning it."""
        event = BusEvent(type=type, payload=payload, source=source)
        await self.publish(event)
        return event

    @property
    def queue_size(self) -> int:
        if self._queue is None:
            return 0
        return self._queue.qsize()

    @property
    def handler_errors(self) -> list[tuple[str, Handler, BaseException]]:
        return list(self._handler_errors)
