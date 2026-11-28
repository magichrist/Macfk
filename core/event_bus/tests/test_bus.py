"""Tests for the Event Bus (T-01-04).

Synthetic fixtures only; nothing depends on the developer's live Mac.
"""

import asyncio

from core.event_bus.bus import BusEvent, EventBus


def _run(coro):
    return asyncio.run(coro)


def _event(type: str = "test.event", **payload) -> BusEvent:
    return BusEvent(type=type, payload=payload)


def test_subscriber_receives_typed_events() -> None:
    bus = EventBus()
    received: list[BusEvent] = []
    bus.subscribe("observation.collected", received.append)

    async def _go() -> None:
        await bus.start()
        try:
            await bus.publish(_event("observation.collected", id="obs-1"))
            await bus.publish(_event("finding.created", id="f-1"))
        finally:
            await bus.stop()

    _run(_go())
    assert len(received) == 1
    assert received[0].type == "observation.collected"
    assert received[0].payload == {"id": "obs-1"}
    assert received[0].event_id


def test_wildcard_subscriber_receives_all_events() -> None:
    bus = EventBus()
    received: list[str] = []
    bus.subscribe("*", lambda event: received.append(event.type))

    async def _go() -> None:
        await bus.start()
        try:
            await bus.publish(_event("a"))
            await bus.publish(_event("b"))
        finally:
            await bus.stop()

    _run(_go())
    assert received == ["a", "b"]


def test_unsubscribe_stops_delivery() -> None:
    bus = EventBus()
    received: list[BusEvent] = []
    bus.subscribe("test.event", received.append)

    async def _go() -> None:
        await bus.start()
        try:
            await bus.publish(_event("test.event"))
            await asyncio.sleep(0.05)  # let the first event be dispatched
            assert len(received) == 1
            assert bus.unsubscribe("test.event", received.append)
            await bus.publish(_event("test.event"))
            await asyncio.sleep(0.05)
        finally:
            await bus.stop()

    _run(_go())
    assert len(received) == 1


def test_sync_and_async_handlers() -> None:
    bus = EventBus()
    results: list[str] = []

    def sync_handler(event):
        results.append("sync:" + event.type)

    async def async_handler(event):
        await asyncio.sleep(0)
        results.append("async:" + event.type)

    bus.subscribe("test.event", sync_handler)
    bus.subscribe("test.event", async_handler)

    async def _go() -> None:
        await bus.start()
        try:
            await bus.publish(_event("test.event"))
        finally:
            await bus.stop()

    _run(_go())
    assert sorted(results) == ["async:test.event", "sync:test.event"]


def test_handler_exception_is_isolated() -> None:
    bus = EventBus()
    received: list[BusEvent] = []

    def crashing(event):
        if event.payload.get("boom"):
            raise RuntimeError("handler boom")

    bus.subscribe("test.event", crashing)
    bus.subscribe("test.event", received.append)

    async def _go() -> None:
        await bus.start()
        try:
            await bus.publish(_event("test.event", boom=True))
            await bus.publish(_event("test.event", ok=True))
        finally:
            await bus.stop()

    _run(_go())
    # The crashing handler stayed subscribed and the bus kept dispatching.
    assert bus.subscriber_count("test.event") == 2
    assert len(received) == 2
    assert len(bus.handler_errors) == 1
    assert isinstance(bus.handler_errors[0][2], RuntimeError)


def test_queue_never_grows_unbounded() -> None:
    bus = EventBus(maxsize=8)
    received: list[int] = []

    async def slow_handler(event):
        await asyncio.sleep(0.01)
        received.append(event.payload["i"])

    bus.subscribe("test.event", slow_handler)

    async def _go() -> None:
        await bus.start()
        try:
            max_seen = 0
            for i in range(40):
                await bus.publish(_event("test.event", i=i))
                max_seen = max(max_seen, bus.queue_size)
            assert max_seen <= 8
        finally:
            await bus.stop()

    _run(_go())
    assert len(received) == 40
    assert received == list(range(40))


def test_publish_nowait_signals_full_queue() -> None:
    bus = EventBus(maxsize=2)

    async def _go() -> None:
        await bus.start()
        try:
            await bus.publish(_event("test.event", i=1))
            await bus.publish(_event("test.event", i=2))
            try:
                bus.publish_nowait(_event("test.event", i=3))
            except asyncio.QueueFull:
                pass
            else:
                raise AssertionError("expected asyncio.QueueFull")
        finally:
            await bus.stop()

    _run(_go())


def test_publish_to_unsubscribed_type_does_not_crash() -> None:
    bus = EventBus()

    async def _go() -> None:
        await bus.start()
        try:
            await bus.publish(_event("nothing.listens"))
        finally:
            await bus.stop()
        assert bus.queue_size == 0

    _run(_go())


def test_publish_event_convenience() -> None:
    bus = EventBus()
    received: list[BusEvent] = []
    bus.subscribe("lifecycle.started", received.append)

    async def _go() -> None:
        await bus.start()
        try:
            event = await bus.publish_event(
                "lifecycle.started", {"module": "x"}, source="launcher"
            )
        finally:
            await bus.stop()
        assert event.type == "lifecycle.started"
        assert received[0] is event
        assert received[0].payload == {"module": "x"}
        assert received[0].source == "launcher"

    _run(_go())


def test_stop_without_start_is_safe() -> None:
    bus = EventBus()
    _run(bus.stop())


def test_maxsize_validation() -> None:
    try:
        EventBus(maxsize=0)
    except ValueError:
        pass
    else:
        raise AssertionError("maxsize=0 should raise ValueError")
