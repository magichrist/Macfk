"""Tests for the native event ingestion adapter (T-01-14).

Synthetic fixtures only; nothing depends on the developer's live Mac. The
transport source is duck-typed (any object with ``receive(timeout)`` plus
``start()``/``stop()``), matching agent-09's
``native.endpoint_security.Python.event_consumer.EventConsumer``.
"""

from __future__ import annotations

import asyncio
import json
import os
import queue
import socket
import struct
import tempfile
from queue import Empty

from core.event_bus.bus import BusEvent, EventBus
from core.event_bus.native_ingestor import IngestionStats, NativeEventIngestor

# agent-09 transport — read-only import; proves alignment with the framed
# Unix-socket contract (length-prefixed JSON, 4-byte big-endian header).
from native.endpoint_security.Python.event_consumer import EventConsumer


def _event(
    event_id: str = "e-1",
    event_type: str = "process_exec",
    source: str = "Endpoint Security",
    **extra: object,
) -> dict:
    obj = {
        "event_id": event_id,
        "timestamp": "2026-01-01T00:00:00Z",
        "event_type": event_type,
        "process_identity": {
            "pid": 1234,
            "start_time": "2026-01-01T00:00:00Z",
            "name": "testproc",
        },
        "event_source": source,
    }
    obj.update(extra)
    return obj


class _FakeSource:
    """In-memory stand-in for agent-09's EventConsumer."""

    def __init__(self) -> None:
        self._q: queue.Queue[dict | None] = queue.Queue()
        self.started = False
        self.stopped = False

    def start(self) -> None:
        self.started = True

    def stop(self, timeout: float = 5.0) -> None:
        self.stopped = True

    def receive(self, timeout: float = 0.25) -> dict | None:
        try:
            return self._q.get(timeout=timeout)
        except Empty:
            return None

    def feed(self, obj: dict) -> None:
        self._q.put(obj)


def _run(coro):
    return asyncio.run(coro)


async def _wait_until(cond, timeout: float = 5.0, interval: float = 0.02) -> bool:
    deadline = asyncio.get_event_loop().time() + timeout
    while asyncio.get_event_loop().time() < deadline:
        if cond():
            return True
        await asyncio.sleep(interval)
    return bool(cond())


def test_ingests_events_into_bus() -> None:
    async def _go() -> None:
        bus = EventBus(maxsize=64)
        received: list[BusEvent] = []
        bus.subscribe("*", received.append)
        source = _FakeSource()
        drops: list[dict] = []
        adapter = NativeEventIngestor(bus, source, on_backpressure=drops.append)
        await bus.start()
        adapter.start()
        try:
            source.feed(_event(event_id="e-1"))
            source.feed(_event(event_id="e-2", event_type="file_modified"))
            assert await _wait_until(lambda: adapter.stats.ingested >= 2)
        finally:
            adapter.stop()
            await bus.stop()

        assert len(received) == 2
        assert received[0].type == "process_exec"
        assert received[0].payload["event_id"] == "e-1"
        assert received[1].type == "file_modified"
        assert adapter.stats.received == 2
        assert adapter.stats.ingested == 2
        assert adapter.stats.dropped == 0
        assert adapter.stats.invalid == 0
        assert drops == []
        assert adapter.replay_buffer_size == 2

    _run(_go())


def test_burst_is_bounded_and_dropped_events_are_reported() -> None:
    async def _go() -> None:
        bus = EventBus(maxsize=8)

        async def slow_handler(event: BusEvent) -> None:
            await asyncio.sleep(0.02)

        bus.subscribe("process_exec", slow_handler)
        source = _FakeSource()
        drops: list[dict] = []
        adapter = NativeEventIngestor(bus, source, on_backpressure=drops.append)
        await bus.start()
        adapter.start()
        try:
            total = 200
            for i in range(total):
                source.feed(_event(event_id=f"e-{i}", i=i))
            # Every event is either ingested or dropped; nothing is lost silently.
            assert await _wait_until(
                lambda: (
                    adapter.stats.received >= total
                    and (adapter.stats.ingested + adapter.stats.dropped) >= total
                ),
                timeout=15,
            )
        finally:
            adapter.stop()
            await bus.stop()

        assert adapter.stats.received == total
        # The bounded bus queue never grows beyond maxsize.
        assert bus.queue_size <= 8
        # Backpressure caused drops, and each drop was reported.
        assert adapter.stats.dropped > 0
        assert len(drops) == adapter.stats.dropped
        assert all(isinstance(d, dict) and "event_id" in d for d in drops)
        # Everything not dropped was ingested.
        assert adapter.stats.ingested + adapter.stats.dropped == total

    _run(_go())


def test_on_backpressure_receives_dropped_event() -> None:
    async def _go() -> None:
        bus = EventBus(maxsize=2)

        async def slow_handler(event: BusEvent) -> None:
            await asyncio.sleep(0.05)

        bus.subscribe("process_exec", slow_handler)
        source = _FakeSource()
        drops: list[dict] = []
        adapter = NativeEventIngestor(bus, source, on_backpressure=drops.append)
        await bus.start()
        adapter.start()
        try:
            # Flood faster than the slow handler can drain; the small queue fills
            # and subsequent events are dropped and reported.
            total = 30
            for i in range(total):
                source.feed(_event(event_id=f"e-{i}"))
            assert await _wait_until(
                lambda: (
                    adapter.stats.received >= total
                    and (adapter.stats.ingested + adapter.stats.dropped) >= total
                ),
                timeout=10,
            )
        finally:
            adapter.stop()
            await bus.stop()

        assert adapter.stats.received == total
        assert bus.queue_size <= 2
        assert adapter.stats.dropped > 0
        assert len(drops) == adapter.stats.dropped
        assert all(isinstance(d, dict) and "event_id" in d for d in drops)
        assert adapter.stats.ingested + adapter.stats.dropped == total

    _run(_go())


def test_replay_republishes_buffered_events() -> None:
    async def _go() -> None:
        bus = EventBus(maxsize=64)
        received: list[str] = []
        bus.subscribe("*", lambda event: received.append(event.type))
        source = _FakeSource()
        adapter = NativeEventIngestor(bus, source)
        await bus.start()
        adapter.start()
        try:
            for i in range(5):
                source.feed(_event(event_id=f"e-{i}"))
            assert await _wait_until(lambda: adapter.stats.ingested == 5)
            # Let the 5 events be dispatched before replaying.
            await asyncio.sleep(0.05)
            adapter.stop()  # stop the pump; buffer still holds the 5 events
            assert adapter.replay_buffer_size == 5
            replayed = adapter.replay()
            assert await _wait_until(lambda: len(received) == 10)
        finally:
            await bus.stop()

        assert replayed == 5
        assert adapter.stats.replayed == 5
        assert received.count("process_exec") == 10

    _run(_go())


def test_replay_reports_drops_when_bus_is_full() -> None:
    async def _go() -> None:
        bus = EventBus(maxsize=1)
        # Fill the (bounded) queue directly with no dispatch running so it stays full.
        bus._ensure_queue()
        bus._queue.put_nowait(BusEvent(type="blocker", payload={}, source="x"))

        source = _FakeSource()
        drops: list[dict] = []
        adapter = NativeEventIngestor(bus, source, on_backpressure=drops.append)
        # Test-only: simulate a previously ingested event sitting in the replay buffer.
        adapter._replay.append(
            BusEvent(type="process_exec", payload={"event_id": "r-1"}, source="x")
        )

        # We run on the bus loop here, so replay publishes synchronously and safely.
        replayed = adapter.replay()

        # Bus queue was full, so nothing could be replayed and the event was reported as lost.
        assert replayed == 0
        assert adapter.stats.replayed == 0
        assert adapter.stats.dropped >= 1
        assert len(drops) >= 1
        assert all(isinstance(d, dict) and "event_id" in d for d in drops)

    _run(_go())


def test_invalid_events_are_not_ingested() -> None:
    async def _go() -> None:
        bus = EventBus(maxsize=64)
        source = _FakeSource()
        adapter = NativeEventIngestor(bus, source)
        await bus.start()
        adapter.start()
        try:
            source.feed("not a dict")
            source.feed({"event_type": "x"})  # missing required Event fields
            source.feed(_event(event_id="ok"))
            assert await _wait_until(lambda: adapter.stats.ingested == 1)
        finally:
            adapter.stop()
            await bus.stop()

        assert adapter.stats.received == 3
        assert adapter.stats.ingested == 1
        assert adapter.stats.invalid == 2
        assert adapter.stats.dropped == 0

    _run(_go())


def test_stats_and_dropped_events_accessors() -> None:
    async def _go() -> None:
        bus = EventBus(maxsize=4)
        source = _FakeSource()
        drops: list[dict] = []
        adapter = NativeEventIngestor(bus, source, on_backpressure=drops.append)
        await bus.start()
        adapter.start()
        try:
            for i in range(10):
                source.feed(_event(event_id=f"e-{i}"))
            assert await _wait_until(lambda: adapter.stats.received == 10)
        finally:
            adapter.stop()
            await bus.stop()

        stats = adapter.stats
        assert isinstance(stats, IngestionStats)
        assert stats.received == 10
        assert stats.ingested + stats.dropped == 10
        dropped = adapter.dropped_events
        assert len(dropped) == stats.dropped
        assert all(isinstance(d, dict) for d in dropped)

    _run(_go())


def test_stop_without_start_is_safe() -> None:
    bus = EventBus()
    source = _FakeSource()
    adapter = NativeEventIngestor(bus, source)
    adapter.stop()  # must not raise


def test_replay_capacity_validation() -> None:
    bus = EventBus()
    source = _FakeSource()
    try:
        NativeEventIngestor(bus, source, replay_capacity=0)
    except ValueError:
        pass
    else:
        raise AssertionError("replay_capacity=0 should raise ValueError")


# ---------------------------------------------------------------------------
# Integration with agent-09's real framed Unix-socket transport.
# ---------------------------------------------------------------------------


def _build_frames(events):
    frames = b""
    for ev in events:
        payload = json.dumps(ev).encode("utf-8")
        frames += struct.pack("!I", len(payload)) + payload
    return frames


def test_integration_with_agent09_transport() -> None:
    """End-to-end: real EventConsumer over a real Unix socket into the bus."""
    socket_path = os.path.join(
        tempfile.gettempdir(), f"macsoc-ingest-test-{os.getpid()}.sock"
    )
    events = [_event(event_id=f"e-{i}") for i in range(3)]

    async def _go() -> None:
        consumer = EventConsumer(socket_path)
        bus = EventBus(maxsize=64)
        received: list[BusEvent] = []
        bus.subscribe("*", received.append)
        drops: list[dict] = []
        adapter = NativeEventIngestor(bus, consumer, on_backpressure=drops.append)
        await bus.start()
        consumer.start()
        adapter.start()
        try:
            # Produce framed events on a client socket (matches EventFraming.swift).
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.connect(socket_path)
            try:
                client.sendall(_build_frames(events))
            finally:
                client.close()
            assert await _wait_until(lambda: adapter.stats.ingested >= 3, timeout=10)
        finally:
            adapter.stop()
            consumer.stop()
            await bus.stop()

        assert adapter.stats.received == 3
        assert adapter.stats.ingested == 3
        assert adapter.stats.dropped == 0
        assert drops == []
        assert len(received) == 3
        assert [r.type for r in received] == [
            "process_exec",
            "process_exec",
            "process_exec",
        ]
        try:
            os.unlink(socket_path)
        except OSError:
            pass

    _run(_go())


def test_integration_with_agent09_transport_reports_drops() -> None:
    """Bounded bus under a burst from the real transport reports drops."""
    socket_path = os.path.join(
        tempfile.gettempdir(), f"macsoc-ingest-burst-{os.getpid()}.sock"
    )
    total = 150

    async def _go() -> None:
        consumer = EventConsumer(socket_path)
        bus = EventBus(maxsize=8)

        async def slow_handler(event: BusEvent) -> None:
            await asyncio.sleep(0.02)

        bus.subscribe("process_exec", slow_handler)
        drops: list[dict] = []
        adapter = NativeEventIngestor(bus, consumer, on_backpressure=drops.append)
        await bus.start()
        consumer.start()
        adapter.start()
        try:
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.connect(socket_path)
            try:
                frames = _build_frames(
                    [_event(event_id=f"e-{i}", i=i) for i in range(total)]
                )
                client.sendall(frames)
            finally:
                client.close()
            assert await _wait_until(
                lambda: (
                    adapter.stats.received >= total
                    and (adapter.stats.ingested + adapter.stats.dropped) >= total
                ),
                timeout=15,
            )
        finally:
            adapter.stop()
            consumer.stop()
            await bus.stop()

        assert adapter.stats.received == total
        assert bus.queue_size <= 8
        assert adapter.stats.dropped > 0
        assert len(drops) == adapter.stats.dropped
        assert adapter.stats.ingested + adapter.stats.dropped == total
        try:
            os.unlink(socket_path)
        except OSError:
            pass

    _run(_go())
