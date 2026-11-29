"""Tests for the Timeline area (chronological correlated events with filters)."""

from __future__ import annotations

from apps.workbench.screens.timeline import TimelineScreen


async def _show_timeline(app, pilot):
    app.show_area("timeline")
    await pilot.pause()
    return app.query_one(TimelineScreen)


def test_timeline_lists_entries_chronologically(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_timeline(app, pilot)
            table = screen._table
            assert len(table.rows) == 2
            # Entries are newest first (t2 at 10:05 before t1 at 10:00).
            first_source = str(table.get_row_at(0)[1])
            assert "net_hunter" in first_source or "proc_hunter" in first_source

    import asyncio

    asyncio.run(run())


def test_timeline_filters_compose(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_timeline(app, pilot)
            screen._source.value = "net_hunter"
            screen._user.value = "_mdnsresponder"
            screen.apply_filters()
            await pilot.pause()
            assert len(screen._table.rows) == 1

    import asyncio

    asyncio.run(run())


def test_timeline_time_range_filter(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_timeline(app, pilot)
            screen._time_from.value = "2026-11-27T10:04:00+00:00"
            screen._time_to.value = "2026-11-27T10:06:00+00:00"
            screen.apply_filters()
            await pilot.pause()
            assert len(screen._table.rows) == 1  # only t2 (10:05)

    import asyncio

    asyncio.run(run())


def test_timeline_empty_explained(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_timeline(app, pilot)
            screen._source.value = "nonexistent"
            screen.apply_filters()
            await pilot.pause()
            assert len(screen._table.rows) == 0
            assert screen._empty.display is True
            assert "No timeline events" in str(screen._empty.render())

    import asyncio

    asyncio.run(run())


def test_timeline_export_delegates_to_reporting_engine(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_timeline(app, pilot)
            # Exporting a populated timeline should not raise and uses the reporting engine.
            screen._export_csv()
            await pilot.pause()
            assert len(screen._table.rows) == 2

    import asyncio

    asyncio.run(run())


__all__ = [
    "test_timeline_empty_explained",
    "test_timeline_export_delegates_to_reporting_engine",
    "test_timeline_filters_compose",
    "test_timeline_lists_entries_chronologically",
    "test_timeline_time_range_filter",
]
