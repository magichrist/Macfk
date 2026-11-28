"""Native event ingestion adapter (T-01-14).

Bridges agent-09's framed Unix-socket transport
(native/endpoint_security/Python/event_consumer.EventConsumer, read-only)
onto :class:`core.event_bus.EventBus`:

* Pulls validated event dicts from the transport consumer's queue.
* Converts each to a :class:`BusEvent`, aligned to the shared
  ``core.contracts.Event`` contract, and publishes onto the bounded
  ``EventBus`` queue.
* When the bus queue is full, the event is *dropped* (never blocks) and the
  ``on_backpressure`` callback is invoked with the dropped event — event-loss
  reporting. Ingestion therefore stays bounded under a simulated burst.
* Keeps a bounded replay buffer of recently ingested events so they can be
  replayed onto the bus after a restart/recovery.

The transport *source* is duck-typed: any object with
``receive(timeout) -> dict | None`` (matching agent-09's ``EventConsumer``)
plus ``start()``/``stop()``. The caller owns the bus and source lifecycle:
start the bus and source before calling :meth:`start`.

All ``asyncio.Queue`` access happens on the bus's event loop (the pump runs as
a task scheduled onto that loop via :func:`asyncio.run_coroutine_threadsafe`);
the blocking socket receive is offloaded to an executor thread, so the adapter
is safe to start from a synchronous caller.
"""

from __future__ import annotations

import asyncio
import threading
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from core.contracts.models import Event  # read-only: frozen shared contract
from core.event_bus.bus import BusEvent, EventBus

# Seconds the pump waits for the next transport event before re-checking stop.
_RECEIVE_TIMEOUT = 0.25


@dataclass
class IngestionStats:
    """Counters for the native ingestion pipeline."""

    received: int = 0
    ingested: int = 0
    dropped: int = 0
    replayed: int = 0
    invalid: int = 0


class NativeEventIngestor:
    """Bounded-queue ingestion of native/Swift events into the event bus."""

    def __init__(
        self,
        bus: EventBus,
        source: Any,
        *,
        replay_capacity: int = 4096,
        on_backpressure: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        if replay_capacity < 1:
            raise ValueError("replay_capacity must be >= 1")
        self.bus = bus
        self.source = source
        self._replay_capacity = int(replay_capacity)
        self._on_backpressure = on_backpressure

        self._stats = IngestionStats()
        self._replay: deque[BusEvent] = deque(maxlen=replay_capacity)
        self._dropped: deque[dict[str, Any]] = deque(maxlen=replay_capacity)
        self._lock = threading.Lock()

        self._stop = threading.Event()
        self._pump_future: Any = None
        self._started = False

    # ---------------------------------------------------------------- queries

    @property
    def stats(self) -> IngestionStats:
        with self._lock:
            return IngestionStats(
                received=self._stats.received,
                ingested=self._stats.ingested,
                dropped=self._stats.dropped,
                replayed=self._stats.replayed,
                invalid=self._stats.invalid,
            )

    @property
    def dropped_events(self) -> list[dict[str, Any]]:
        """Recently dropped events (bounded), for event-loss reporting."""
        with self._lock:
            return list(self._dropped)

    @property
    def replay_buffer_size(self) -> int:
        with self._lock:
            return len(self._replay)

    # ---------------------------------------------------------------- replay

    def replay(self) -> int:
        """Replay buffered events onto the bus.

        Returns the number of events republished. Events that no longer fit in
        the (bounded) bus queue are reported via ``on_backpressure`` and
        counted as dropped.
        """
        count = 0
        while True:
            with self._lock:
                if not self._replay:
                    break
                event = self._replay.popleft()
            try:
                self.bus.publish_nowait(event)
            except asyncio.QueueFull:
                raw = {
                    "event_id": event.event_id,
                    "type": event.type,
                    "timestamp": event.timestamp,
                    "source": event.source,
                    "payload": event.payload,
                }
                with self._lock:
                    self._stats.dropped += 1
                    self._dropped.append(raw)
                if self._on_backpressure is not None:
                    try:
                        self._on_backpressure(raw)
                    except (
                        Exception
                    ):  # pragma: no cover - callback must not kill ingestor
                        pass
                break
            else:
                with self._lock:
                    count += 1
                    self._stats.replayed += 1
        return count

    # ---------------------------------------------------------------- lifecycle

    def start(self) -> None:
        """Start the ingestion pump.

        The bus and the transport source must already be started by the
        caller; the ingestor only drains ``source`` into ``bus``. The pump
        runs as a task on the bus's event loop, so all queue access stays on a
        single thread.
        """
        if self._started:
            return
        self._stop.clear()
        loop = self._bus_loop()
        self._pump_future = asyncio.run_coroutine_threadsafe(self._pump(), loop)
        self._started = True

    def stop(self, timeout: float = 5.0) -> None:
        """Stop the ingestion pump and the transport source."""
        if not self._started:
            return
        self._stop.set()
        self._pump_future = None
        try:
            self.source.stop(timeout=timeout)
        except Exception:  # pragma: no cover - defensive
            pass
        self._started = False

    # ---------------------------------------------------------------- internals

    def _bus_loop(self) -> asyncio.AbstractEventLoop:
        """Return the event loop the bus dispatches on.

        After ``bus.start()`` the dispatch task runs on the bus loop; fall back
        to the running/current loop otherwise. The caller should start the bus
        before starting the ingestor.
        """
        task = self.bus._dispatch_task
        if task is not None:
            return task.get_loop()
        try:
            return asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.get_event_loop()

    async def _pump(self) -> None:
        """Drain the transport source and publish into the bus (bus loop)."""
        loop = asyncio.get_running_loop()
        while not self._stop.is_set():
            try:
                obj = await loop.run_in_executor(
                    None, self.source.receive, _RECEIVE_TIMEOUT
                )
            except Exception:  # transport hiccup; keep draining
                with self._lock:
                    self._stats.invalid += 1
                continue
            if obj is None:
                continue
            self._ingest(obj)

    def _ingest(self, obj: Any) -> None:
        with self._lock:
            self._stats.received += 1
        event = self._to_bus_event(obj)
        if event is None:
            with self._lock:
                self._stats.invalid += 1
            return
        self._publish(event, obj)

    def _to_bus_event(self, obj: Any) -> BusEvent | None:
        """Align a raw transport event to the shared Event contract and wrap it."""
        if not isinstance(obj, dict):
            return None
        try:
            Event.model_validate(obj)  # read-only contract alignment check
        except Exception:
            return None
        return BusEvent(
            type=str(obj.get("event_type", "native.event")),
            payload=obj,
            source=str(obj.get("event_source", "native")),
        )

    def _publish(self, event: BusEvent, raw: dict[str, Any]) -> None:
        try:
            # Same loop as the bus dispatch task -> thread-safe.
            self.bus.publish_nowait(event)
        except asyncio.QueueFull:
            with self._lock:
                self._stats.dropped += 1
                self._dropped.append(raw)
            if self._on_backpressure is not None:
                try:
                    self._on_backpressure(raw)
                except Exception:  # pragma: no cover - callback must not kill ingestor
                    pass
            return
        with self._lock:
            self._stats.ingested += 1
            self._replay.append(event)
