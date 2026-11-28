"""Tests for T-02-10: Non-blocking module execution.

A simulated slow module does not freeze the TUI; cancellation works. Progress is
tracked through AppState; the UI remains responsive while a run is in flight.
"""

from __future__ import annotations

import asyncio

from textual.coordinate import Coordinate

from apps.workbench.screens.tools import ToolsScreen
from apps.workbench.tests.fakes import FakeCoreAPI


class SlowCoreAPI(FakeCoreAPI):
    """Fake whose run_module sleeps, simulating a slow module."""

    async def run_module(self, module_id, *, context=None, options=None):
        self.launch_calls.append(module_id)
        await asyncio.sleep(2)  # simulate a slow, long-running module
        return self.run_module_result


def test_slow_module_does_not_freeze_tui(app, state):
    state.core = SlowCoreAPI()

    async def run():
        screen = ToolsScreen()
        async with app.run_test() as pilot:
            app.push_screen(screen)
            await pilot.pause()
            screen._table.cursor_coordinate = Coordinate(0, 0)
            await pilot.pause()
            screen.launch_selected()
            await pilot.pause()
            # The run is in flight and the UI reports busy...
            assert state.launch_busy is True
            assert state.is_running("mod_a") or "mod_a" in state.run_progress
            # ...but the TUI remains responsive: we can switch screens without blocking.
            app.action_show_overview()
            await pilot.pause()
            assert app.state.current_view == "overview"
            app.pop_screen()
            await pilot.pause()

    asyncio.run(run())


def test_cancellation_works(app, state):
    state.core = SlowCoreAPI()

    async def run():
        screen = ToolsScreen()
        async with app.run_test() as pilot:
            app.push_screen(screen)
            await pilot.pause()
            screen._table.cursor_coordinate = Coordinate(0, 0)
            await pilot.pause()
            screen.launch_selected()
            await pilot.pause()
            assert state.launch_busy is True
            # Cancel the in-flight run.
            screen.cancel_selected()
            await pilot.pause()
            assert "mod_a" in state.core.cancel_calls
            app.pop_screen()
            await pilot.pause()

    asyncio.run(run())


__all__ = [
    "test_cancellation_works",
    "test_slow_module_does_not_freeze_tui",
]
