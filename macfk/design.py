"""MacSOC TUI palette — the TUI-Maker 'Female Cyber Space' palette.

Exact constants from the TUI-Maker skill. Do not improvise colours: role
assignment is documented in ``apps/workbench/css`` / the skill spec.
"""

# Panels — warm charcoal, NEVER purple or blue
DARK_PANEL_BG = "#1c1810"
DEEP_PANEL_BG = "#0f0d0a"
SELECTED_BG = "#3a2a0f"
HOVER_BG = "#4a3512"

# Rose / magenta accents
FEMME_PINK = "#ff5fa2"
GUMMY_PINK = "#ff2e88"  # structural pink: borders, dividers
GUMMY_LIGHT_PINK = "#ff9ec9"  # TEXT pink: hints, labels, `$ command` lines
GUMMY_RED = "#ff5c7a"  # errors only

# Warm highlights
AMBER = "#ffb454"  # focus border, mode indicator, primary button
YELLOW = "#ffe08a"  # selected text, active text
PHOSPHOR = "#b6ff5c"  # success, headers, names

# Text
TEXT_PRIMARY = "#fff4dd"
TEXT_MUTED = "#cdbb95"

# Backwards-compatible aliases (used by the pre-existing widget code).
GUMMY_GREEN = PHOSPHOR
PHOSPHOR_CYAN = PHOSPHOR
GUMMY_AMBER = AMBER

# Severity is encoded with an icon/label AND colour — never colour alone.
# Shared by the TUI (badges) and the CLI (table cells).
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
