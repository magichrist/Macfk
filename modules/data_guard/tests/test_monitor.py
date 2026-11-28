"""Tests for the FSEvents monitoring lifecycle (agent-08, T-08-06).

Covers: clean start/stop, bounded queues with event-loss reporting, restart
after stop, and no leaked dispatch tasks. Synthetic events only; real FSEvents
delivery is the native bridge (agent-09) and is not a prerequisite here.
"""

from __future__ import annotations

import asyncio

from modules.data_guard.monitor import FSEventsMonitor

from .conftest import make_event


def run(coro):
    return asyncio.run(coro)


async def _start_stop(monitor):
    await monitor.start()
    await monitor.stop()


async def _ingest_and_stop(monitor, event):
    await monitor.start()
    monitor.ingest(event)
    await monitor.stop()


def test_start_and_stop_are_clean_and_idempotent():
    monitor = FSEventsMonitor(maxsize=64)
    assert not monitor.is_running
    run(_start_stop(monitor))
    assert monitor.is_running is False
    run(_start_stop(monitor))  # idempotent around a full stop/start cycle
    assert not monitor.is_running


def test_start_then_stop_with_re_start_in_between():
    monitor = FSEventsMonitor(maxsize=64)

    async def scenario():
        await monitor.start()
        assert monitor.is_running
        await monitor.start()  # idempotent while running
        assert monitor.is_running
        await monitor.stop()
        assert not monitor.is_running
        await monitor.stop()  # idempotent after stop
        await monitor.start()  # restart works
        assert monitor.is_running
        await monitor.stop()
        assert not monitor.is_running

    run(scenario())


def test_stop_without_start_is_safe():
    monitor = FSEventsMonitor(maxsize=64)
    run(monitor.stop())  # must not raise
    assert not monitor.is_running


def test_ingested_events_are_dispatched_to_handlers():
    monitor = FSEventsMonitor(maxsize=64)
    received: list[dict] = []

    def handler(event):
        received.append(event)

    monitor.subscribe(handler)
    try:
        run(_ingest_and_stop(monitor, make_event(event_id="ev-1").__dict__))
    finally:
        monitor.unsubscribe(handler)
    assert len(received) == 1
    assert received[0]["event_id"] == "ev-1"


def test_bounded_queue_drops_events_and_reports_loss():
    monitor = FSEventsMonitor(maxsize=2)

    async def scenario():
        await monitor.start()
        assert monitor.ingest(make_event(event_id="ev-1").__dict__) is True
        assert monitor.ingest(make_event(event_id="ev-2").__dict__) is True
        assert (
            monitor.ingest(make_event(event_id="ev-3").__dict__) is False
        )  # queue full
        assert monitor.ingest(make_event(event_id="ev-4").__dict__) is False
        await monitor.stop()

    run(scenario())
    stats = monitor.stats()
    assert stats["ingested"] == 2
    assert stats["dropped"] == 2
    assert stats["queue_size"] == 0  # drained on stop
    loss = monitor.loss_report()
    assert loss["dropped"] == 2
    assert loss["loss_event_count"] == 2
    assert all(le["reason"] == "queue_full" for le in loss["loss_events"])


def test_ingest_when_not_running_is_recorded_as_loss():
    monitor = FSEventsMonitor(maxsize=64)
    assert monitor.ingest(make_event(event_id="ev-1").__dict__) is False
    loss = monitor.loss_report()
    assert loss["dropped"] == 1
    assert loss["loss_events"][0]["reason"] == "monitor_not_running"


def test_no_dispatch_task_leaks_after_stop():
    monitor = FSEventsMonitor(maxsize=64)
    run(_start_stop(monitor))
    assert monitor._dispatch_task is None or monitor._dispatch_task.done()
    assert monitor._queue is None


def test_handler_failure_never_kills_the_monitor():
    monitor = FSEventsMonitor(maxsize=64)
    calls: list[dict] = []

    def bad_handler(event):
        raise RuntimeError("handler boom")

    def good_handler(event):
        calls.append(event)

    monitor.subscribe(bad_handler)
    monitor.subscribe(good_handler)
    try:
        run(_ingest_and_stop(monitor, make_event(event_id="ev-1").__dict__))
    finally:
        monitor.unsubscribe(bad_handler)
        monitor.unsubscribe(good_handler)
    assert len(calls) == 1


def test_unsubscribe_stops_delivery():
    monitor = FSEventsMonitor(maxsize=64)
    received: list[dict] = []

    def handler(event):
        received.append(event)

    monitor.subscribe(handler)
    assert monitor.handler_count == 1
    assert monitor.unsubscribe(handler) is True
    assert monitor.handler_count == 0
    assert monitor.unsubscribe(handler) is False

    async def scenario():
        await monitor.start()
        monitor.ingest(make_event(event_id="ev-1").__dict__)
        await monitor.stop()

    run(scenario())
    assert received == []


def test_stats_shape():
    monitor = FSEventsMonitor(maxsize=128)
    stats = monitor.stats()
    assert stats["maxsize"] == 128
    assert stats["is_running"] is False
    assert set(stats) >= {
        "ingested",
        "dispatched",
        "dropped",
        "queue_size",
        "maxsize",
        "is_running",
    }
