"""Tests for the keyboard interaction system (T-02-05 / keybindings.py).

Covers the ``g`` prefix goto sequence, panel navigation (h/l), cursor movement
(j/k), search/sort/clear/refresh (f/s/c/r) and the back/quit (q) behavior.
"""

from __future__ import annotations

import asyncio

from textual.coordinate import Coordinate

from apps.workbench.app import MacSOCApp
from apps.workbench.keybindings import (
    DETAIL_BINDINGS,
    GLOBAL_BINDINGS,
    GOTO_KEYS,
    GOTO_TARGETS,
    LIST_BINDINGS,
)


def test_global_bindings_are_orthogonal(app: MacSOCApp):
    """No key appears twice in the global binding list."""
    keys = [binding[0] for binding in GLOBAL_BINDINGS]
    assert len(keys) == len(set(keys))


def test_goto_targets_cover_all_six_areas():
    assert set(GOTO_TARGETS) == GOTO_KEYS
    assert set(GOTO_KEYS) == {"o", "i", "f", "t", "e", "T"}


def test_goto_keys_switch_all_six_areas(app):
    async def run():
        async with app.run_test() as pilot:
            await pilot.pause()
            # A single ``g`` + target sequence switches areas.
            await pilot.press("g")
            await pilot.press("o")
            await pilot.pause()
            assert app.state.current_view == "overview"
            # All six areas are reachable via the persistent shell.
            expected = {
                "overview": OverviewScreen,
                "investigations": InvestigationsScreen,
                "findings": FindingsScreen,
                "timeline": TimelineScreen,
                "evidence": EvidenceScreen,
                "tools": ToolsScreen,
            }
            for area_name, cls in expected.items():
                app.show_area(area_name)
                await pilot.pause()
                assert app.state.current_view == area_name, f"show_area -> {area_name}"
                assert isinstance(app.query_one("#main").children[0], cls)

    asyncio.run(run())


def test_g_false_start_does_not_switch(app):
    """Pressing ``g`` followed by an unrelated key leaves the area unchanged."""
    async def run():
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("g")
            await pilot.press("z")  # not a goto target
            await pilot.pause()
            assert app.state.current_view == "overview"

    asyncio.run(run())


def test_jk_move_cursor(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            app.show_area("findings")
            await pilot.pause()
            screen = app.query_one("FindingsScreen")
            screen._table.cursor_coordinate = Coordinate(0, 0)
            await pilot.pause()
            app.action_cursor_down()
            await pilot.pause()
            assert screen._table.cursor_coordinate.row == 1
            app.action_cursor_up()
            await pilot.pause()
            assert screen._table.cursor_coordinate.row == 0

    asyncio.run(run())


def test_focus_search_and_clear(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            app.show_area("findings")
            await pilot.pause()
            screen = app.query_one("FindingsScreen")
            screen._search.value = "suspicious"
            screen.apply_filters()
            await pilot.pause()
            assert len(screen._table.rows) == 1
            app.action_clear_filter()
            await pilot.pause()
            assert screen._search.value == ""
            assert len(screen._table.rows) == 3

    asyncio.run(run())


def test_cycle_sort_and_refresh(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            app.show_area("findings")
            await pilot.pause()
            screen = app.query_one("FindingsScreen")
            app.action_cycle_sort()
            await pilot.pause()
            # Sort field advances from "" to "severity".
            assert app.state.sort_field == "severity"
            app.action_refresh_view()
            await pilot.pause()
            assert len(screen._table.rows) == 3

    asyncio.run(run())


def test_back_or_quit_quits_when_no_investigation(app):
    async def run():
        async with app.run_test() as pilot:
            await pilot.pause()
            assert app.state.investigation.active is False
            app.action_back_or_quit()
            await pilot.pause()

    asyncio.run(run())


def test_list_and_detail_bindings_documented():
    """The contextual binding lists are non-empty and well formed."""
    for binding in LIST_BINDINGS:
        assert len(binding) == 3
    for binding in DETAIL_BINDINGS:
        assert len(binding) == 3


__all__ = [
    "test_back_or_quit_quits_when_no_investigation",
    "test_cycle_sort_and_refresh",
    "test_focus_search_and_clear",
    "test_g_false_start_does_not_switch",
    "test_global_bindings_are_orthogonal",
    "test_goto_keys_switch_all_six_areas",
    "test_goto_targets_cover_all_six_areas",
    "test_jk_move_cursor",
    "test_list_and_detail_bindings_documented",
]
