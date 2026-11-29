"""Tests for non-blocking module execution (T-02-10).

A simulated slow module does not freeze the TUI; cancellation works. Progress is
tracked through AppState; the UI remains responsive while a run is in flight.
"""

from __future__ import annotations

import asyncio

from textual.coordinate import Coordinate

from apps.workbench.tests.fakes import FakeCoreAPI


class SlowCoreAPI(FakeCoreAPI):
    """Fake whose run_module sleeps, simulating a slow, long-running module."""

    async def run_module(self, module_id, *, context=None, options=None):
        self.launch_calls.append(module_id)
        await asyncio.sleep(2)  # simulate a slow, long-running module
        return self.run_module_result


async def _launch_first_module(app, pilot, screen):
    screen._table.cursor_coordinate = Coordinate(0, 0)
    await pilot.pause()
    screen.launch_selected()
    await pilot.pause()


def test_slow_module_does_not_freeze_tui(app, state):
    state.core = SlowCoreAPI()

    async def run():
        async with app.run_test() as pilot:
            app.show_area("tools")
            await pilot.pause()
            screen = app.query_one("#main").children[0]
            await _launch_first_module(app, pilot, screen)
            # The run is in flight and the UI reports busy...
            assert state.launch_busy is True
            assert state.is_running("mod_a") or "mod_a" in state.run_progress
            # ...but the TUI remains responsive: we can switch areas without blocking.
            app.action_show_overview()
            await pilot.pause()
            assert app.state.current_view == "overview"

    asyncio.run(run())


def test_cancellation_works(app, state):
    state.core = SlowCoreAPI()

    async def run():
        async with app.run_test() as pilot:
            app.show_area("tools")
            await pilot.pause()
            screen = app.query_one("#main").children[0]
            await _launch_first_module(app, pilot, screen)
            assert state.launch_busy is True
            # Cancel the in-flight run.
            screen.cancel_selected()
            await pilot.pause()
            assert "mod_a" in state.core.cancel_calls

    asyncio.run(run())


__all__ = [
    "test_cancellation_works",
    "test_slow_module_does_not_freeze_tui",
]
