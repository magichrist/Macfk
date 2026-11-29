"""Tests for the Tools area (search, launch, cancellation).

Launching a tool calls the shared module manager API only.
"""

from __future__ import annotations

import asyncio

from textual.coordinate import Coordinate

from apps.workbench.screens.tools import ToolsScreen


async def _show_tools(app, pilot):
    app.show_area("tools")
    await pilot.pause()
    return app.query_one(ToolsScreen)


def test_tools_lists_modules(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_tools(app, pilot)
            table = screen._table
            assert len(table.rows) == 3

    asyncio.run(run())


def test_tools_search_filters_modules(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_tools(app, pilot)
            screen._search.value = "mod_b"
            screen.apply_filters()
            await pilot.pause()
            assert len(screen._table.rows) == 1

    asyncio.run(run())


def test_launch_uses_run_module(app, state, fake_core):
    """Launching a healthy module invokes core.run_module (module manager API)."""

    async def run():
        async with app.run_test() as pilot:
            screen = await _show_tools(app, pilot)
            # Position the cursor on the first row (mod_a).
            screen._table.cursor_coordinate = Coordinate(0, 0)
            await pilot.pause()
            screen.launch_selected()
            await pilot.pause()
            assert "mod_a" in fake_core.launch_calls

    asyncio.run(run())


def test_launch_blocked_when_unhealthy(app, fake_core):
    """An unhealthy / permission-missing module is not launched."""

    async def run():
        async with app.run_test() as pilot:
            screen = await _show_tools(app, pilot)
            # mod_b is the second row (sorted by module_id): unhealthy, missing permissions.
            screen._table.cursor_coordinate = Coordinate(1, 0)
            await pilot.pause()
            screen.launch_selected()
            await pilot.pause()
            assert "mod_b" not in fake_core.launch_calls

    asyncio.run(run())


__all__ = [
    "test_launch_blocked_when_unhealthy",
    "test_launch_uses_run_module",
    "test_tools_lists_modules",
    "test_tools_search_filters_modules",
]
