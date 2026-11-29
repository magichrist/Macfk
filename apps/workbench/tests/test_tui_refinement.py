"""Pilot tests for the TUI palette, App-owned CSS, and focus model.

Covers the palette variables (no blue), App-owned CSS, focus model, and the
no-color-only severity encoding. These test the implementation, not plan docs.
"""

from __future__ import annotations

import asyncio

from textual.coordinate import Coordinate

from apps.workbench.app import MacSOCApp
from apps.workbench.design import (
    AMBER,
    DEEP_PANEL_BG,
    GUMMY_LIGHT_PINK,
    GUMMY_PINK,
    PHOSPHOR,
    SEVERITY_ICONS,
)


async def _settled(pilot) -> None:
    await asyncio.sleep(0.12)
    await pilot.pause()
    await pilot.pause()


def test_no_blue_theme_variables(app: MacSOCApp) -> None:
    """Textual's blue defaults are overridden with the MacSOC palette."""
    variables = app.get_css_variables()
    blue_hexes = {"#38bdf8", "#0f172a", "#1e293b", "#3b82f6"}
    for key in ("primary", "accent", "background", "surface", "border"):
        assert variables[key].lower() not in blue_hexes, (key, variables[key])
    assert variables["primary"] == AMBER
    assert variables["accent"] == AMBER
    assert variables["background"] == DEEP_PANEL_BG


def test_css_lives_on_app_not_css_path(app: MacSOCApp) -> None:
    """All styling is App.CSS per the TUI-Maker contract."""
    assert "DataTable" in MacSOCApp.CSS
    assert GUMMY_PINK in MacSOCApp.CSS
    assert GUMMY_LIGHT_PINK in MacSOCApp.CSS
    assert DEEP_PANEL_BG in MacSOCApp.CSS
    assert "CSS_PATH" not in MacSOCApp.__dict__


def test_focus_starts_on_table_not_search(app: MacSOCApp) -> None:
    """Startup focus is the primary table; `/` activates search explicitly."""

    async def run() -> None:
        async with app.run_test() as pilot:
            await _settled(pilot)
            focused = app.focused
            assert focused is not None
            # The Overview area focuses its primary table on mount.
            assert focused.id in ("overview-findings", "overview-modules"), focused.id
            # `/` moves focus to a search field if the screen has one; Overview
            # has no search field, so it notifies instead of crashing.
            await pilot.press("/")
            await _settled(pilot)

    asyncio.run(run())


def test_severity_badges_have_icons(app: MacSOCApp) -> None:
    """Every severity has an icon/label so colour is never the only channel."""
    assert set(SEVERITY_ICONS) == {"critical", "high", "medium", "low", "info"}
    for severity, (icon, _color) in SEVERITY_ICONS.items():
        assert icon, severity


def test_view_switching_preserves_focus_model(app: MacSOCApp) -> None:
    """Switching views via the ``g`` sequence works and the focus helper works."""

    async def run() -> None:
        async with app.run_test() as pilot:
            await _settled(pilot)
            await pilot.press("g")
            await pilot.press("T")  # tools
            await _settled(pilot)
            app.action_focus_explorer()
            await _settled(pilot)
            assert app.focused is not None

    asyncio.run(run())


__all__ = [
    "test_css_lives_on_app_not_css_path",
    "test_focus_starts_on_table_not_search",
    "test_no_blue_theme_variables",
    "test_severity_badges_have_icons",
    "test_view_switching_preserves_focus_model",
]
