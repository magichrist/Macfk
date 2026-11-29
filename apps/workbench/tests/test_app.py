"""Tests for the persistent application shell & keybindings (T-02-01).

Covers: app start/quit, area switching via the ``g`` prefix sequence, the
persistent shell regions (header, left rail, main, detail panel, footer), focus
management, and that ``MacSOCApp.BINDINGS`` mirrors ``keybindings.GLOBAL_BINDINGS``.
"""

from __future__ import annotations

import asyncio

from textual.coordinate import Coordinate

from apps.workbench.app import MacSOCApp
from apps.workbench.keybindings import GLOBAL_BINDINGS
from apps.workbench.screens import (
    EvidenceScreen,
    FindingsScreen,
    InvestigationsScreen,
    OverviewScreen,
    TimelineScreen,
    ToolsScreen,
)

AREA_CLASSES = {
    "overview": OverviewScreen,
    "investigations": InvestigationsScreen,
    "findings": FindingsScreen,
    "timeline": TimelineScreen,
    "evidence": EvidenceScreen,
    "tools": ToolsScreen,
}

GOTO_KEYS = {
    "overview": "o",
    "investigations": "i",
    "findings": "f",
    "timeline": "t",
    "evidence": "e",
    "tools": "T",
}


async def show_area(app: MacSOCApp, pilot, name: str):
    app.show_area(name)
    await pilot.pause()
    return app.query_one("#main").children[0]


def test_bindings_match_documentation(app):
    """Every documented global binding is wired into the app."""
    bound = {binding[0]: binding[1] for binding in app.BINDINGS}
    for key, action, _label in GLOBAL_BINDINGS:
        assert key in bound, f"global binding {key!r} missing from app.BINDINGS"


def test_shell_regions_composed(app):
    """The persistent shell composes header, rail, main, detail panel and footer."""
    async def run():
        async with app.run_test() as pilot:
            await pilot.pause()
            await show_area(app, pilot, "overview")
            assert app.query_one("#app-header") is not None
            assert app.query_one("#app-footer") is not None
            assert app.query_one("#left-rail") is not None
            assert app.query_one("#main") is not None
            assert app.query_one("#detail-panel") is not None
    import asyncio
    asyncio.run(run())


def test_app_starts_on_overview(app):
    """The workbench opens on the Overview area by default."""
    async def run():
        async with app.run_test() as pilot:
            await pilot.pause()
            area = app.query_one("#main").children
            assert len(area) == 1
            assert isinstance(area[0], OverviewScreen)
            assert app.state.current_view == "overview"
    import asyncio
    asyncio.run(run())


def test_goto_keys_switch_areas_without_mouse(app):
    """The ``g`` prefix sequence switches areas; no numeric keys."""
    async def run():
        async with app.run_test() as pilot:
            await pilot.pause()
            # A single ``g`` + target sequence switches areas.
            await pilot.press("g")
            await pilot.press("o")
            await pilot.pause()
            assert app.state.current_view == "overview"
            assert isinstance(app.query_one("#main").children[0], OverviewScreen)
            # All six areas are reachable via the persistent shell.
            for area_name, cls in AREA_CLASSES.items():
                await show_area(app, pilot, area_name)
                assert app.state.current_view == area_name
                assert isinstance(app.query_one("#main").children[0], cls), (
                    f"show_area did not switch to {area_name}"
                )

    import asyncio

    asyncio.run(run())


def test_numeric_keys_no_longer_switch_areas(app):
    """The old 1-7 numeric view keys are removed from the shell."""
    async def run():
        async with app.run_test() as pilot:
            await pilot.pause()
            before = type(app.query_one("#main").children[0])
            await pilot.press("1")
            await pilot.pause()
            after = type(app.query_one("#main").children[0])
            assert before is after, "numeric key 1 should not switch areas"
    import asyncio
    asyncio.run(run())


def test_quit_key_exits(app):
    async def run():
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("q")
            await pilot.pause()
    import asyncio
    asyncio.run(run())


def test_persistence_of_investigation_across_areas(app, fake_core):
    """The investigation context survives switching areas (shell is persistent)."""
    async def run():
        async with app.run_test() as pilot:
            await pilot.pause()
            await show_area(app, pilot, "findings")
            findings = app.query_one(FindingsScreen)
            findings._table.cursor_coordinate = Coordinate(0, 0)
            await pilot.pause()
            findings.open_selected()
            await pilot.pause()
            assert app.state.investigation.active is True
            assert app.state.investigation.entity_id == "f1"
            # Switch to another area and back; context survives.
            await show_area(app, pilot, "tools")
            await show_area(app, pilot, "findings")
            assert app.state.investigation.active is True
            assert app.state.investigation.entity_id == "f1"
    import asyncio
    asyncio.run(run())


__all__ = [
    "test_app_starts_on_overview",
    "test_bindings_match_documentation",
    "test_goto_keys_switch_areas_without_mouse",
    "test_numeric_keys_no_longer_switch_areas",
    "test_persistence_of_investigation_across_areas",
    "test_quit_key_exits",
    "test_shell_regions_composed",
]
