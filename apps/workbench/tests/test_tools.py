"""Tests for T-02-03: Tools catalog screen.

Search/filter works; launching a tool calls the module manager API only.
"""

from __future__ import annotations

from textual.coordinate import Coordinate

from apps.workbench.screens.tools import ToolsScreen


def test_tools_lists_modules(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = ToolsScreen()
            app.push_screen(screen)
            await pilot.pause()
            table = screen._table
            assert len(table.rows) == 3
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


def test_tools_search_filters_modules(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = ToolsScreen()
            app.push_screen(screen)
            await pilot.pause()
            screen._search.value = "mod_b"
            screen.apply_filters()
            await pilot.pause()
            assert len(screen._table.rows) == 1
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


def test_launch_uses_run_module(app, state, fake_core):
    """Launching a healthy module invokes core.run_module (module manager API)."""
    screen = ToolsScreen()

    async def run():
        async with app.run_test() as pilot:
            app.push_screen(screen)
            await pilot.pause()
            # Position the cursor on the first row (mod_a).
            screen._table.cursor_coordinate = Coordinate(0, 0)
            await pilot.pause()
            screen.launch_selected()
            await pilot.pause()
            assert "mod_a" in fake_core.launch_calls
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


def test_launch_blocked_when_unhealthy(app, fake_core):
    """An unhealthy / permission-missing module is not launched."""
    screen = ToolsScreen()

    async def run():
        async with app.run_test() as pilot:
            app.push_screen(screen)
            await pilot.pause()
            # mod_b is the second row (sorted by module_id): unhealthy, missing permissions.
            screen._table.cursor_coordinate = Coordinate(1, 0)
            await pilot.pause()
            screen.launch_selected()
            await pilot.pause()
            assert "mod_b" not in fake_core.launch_calls
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


__all__ = [
    "test_launch_blocked_when_unhealthy",
    "test_launch_uses_run_module",
    "test_tools_lists_modules",
    "test_tools_search_filters_modules",
]
