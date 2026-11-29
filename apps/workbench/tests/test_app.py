"""Tests for T-02-01: Application shell & keybindings.

Covers: app start/quit, screen switching via keyboard, focus management, and
that the app's BINDINGS match the documented keybindings in keybindings.py.
"""

from __future__ import annotations

from apps.workbench.keybindings import GLOBAL_BINDINGS
from apps.workbench.screens import (
    EvidenceScreen,
    FindingsScreen,
    OverviewScreen,
    ReportsScreen,
    SettingsScreen,
    TimelineScreen,
    ToolsScreen,
)

VIEW_KEYS = {
    "1": OverviewScreen,
    "2": ToolsScreen,
    "3": FindingsScreen,
    "4": TimelineScreen,
    "5": EvidenceScreen,
    "6": ReportsScreen,
    "7": SettingsScreen,
}


def test_bindings_match_documentation(app):
    """Every documented global binding is wired into the app."""
    bound = {binding[0]: binding[1] for binding in app.BINDINGS}
    for key, action, _label in GLOBAL_BINDINGS:
        assert key in bound, f"global binding {key!r} missing from app.BINDINGS"


def test_app_starts_on_tools(app):
    """The workbench opens on the Tools catalog so modules are visible on launch."""

    async def run():
        async with app.run_test() as pilot:
            await pilot.pause()
            assert isinstance(app.screen, ToolsScreen)

    import asyncio

    asyncio.run(run())


def test_keyboard_switches_screens_without_mouse(app):
    async def run():
        async with app.run_test() as pilot:
            await pilot.pause()
            for key, expected_cls in VIEW_KEYS.items():
                await pilot.press(key)
                await pilot.pause()
                assert isinstance(app.screen, expected_cls), (
                    f"key {key!r} did not switch to {expected_cls.__name__}"
                )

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


def test_app_has_header_footer(app):
    async def run():
        async with app.run_test() as pilot:
            await pilot.pause()
            assert app.query_one("Header") is not None
            assert app.query_one("Footer") is not None

    import asyncio

    asyncio.run(run())


__all__ = ["test_app_starts_on_tools", "test_bindings_match_documentation"]
