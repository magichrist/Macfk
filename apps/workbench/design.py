"""Workbench palette — re-exported from the unified ``macfk`` package.

The TUI-Maker palette lives in one place (``macfk.design``) so the CLI and TUI
stay consistent. This module keeps the workbench's historical import path.
"""

from macfk.design import (
    AMBER,
    DARK_PANEL_BG,
    DEEP_PANEL_BG,
    FEMME_PINK,
    GUMMY_AMBER,
    GUMMY_GREEN,
    GUMMY_LIGHT_PINK,
    GUMMY_PINK,
    GUMMY_RED,
    HOVER_BG,
    PHOSPHOR,
    PHOSPHOR_CYAN,
    SELECTED_BG,
    TEXT_MUTED,
    TEXT_PRIMARY,
    YELLOW,
)

# Severity badge pairs an icon/label with colour — never colour alone.
SEVERITY_ICONS = {
    "critical": ("!!", GUMMY_RED),
    "high": ("!", GUMMY_RED),
    "medium": ("~", AMBER),
    "low": ("-", YELLOW),
    "info": ("i", PHOSPHOR),
}

__all__ = [
    "AMBER",
    "DARK_PANEL_BG",
    "DEEP_PANEL_BG",
    "FEMME_PINK",
    "GUMMY_AMBER",
    "GUMMY_GREEN",
    "GUMMY_LIGHT_PINK",
    "GUMMY_PINK",
    "GUMMY_RED",
    "HOVER_BG",
    "PHOSPHOR",
    "PHOSPHOR_CYAN",
    "SELECTED_BG",
    "SEVERITY_ICONS",
    "TEXT_MUTED",
    "TEXT_PRIMARY",
    "YELLOW",
]
