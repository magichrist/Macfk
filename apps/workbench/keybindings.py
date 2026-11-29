"""Global keybinding reference for the MacSOC workbench TUI.

Every keyboard binding wired into :class:`apps.workbench.app.MacSOCApp` is
documented here. This file is the single source of truth for the key map and is
referenced by the footer hints / help panel. Bindings are intentionally
orthogonal so the app is fully operable without a mouse.

Modifier key names follow Textual's convention (e.g. ``ctrl-c``, ``shift-enter``).

The TUI uses a persistent shell (header, left rail, main content, detail panel,
footer) rather than disconnected numbered screens. Areas are switched with the
``g`` prefix sequence (``g o`` / ``g i`` / ``g f`` / ``g t`` / ``g e`` / ``g T``)
instead of the old numeric keys ``1``-``7``.

Global bindings (available on every screen):

* ``up`` / ``down`` — Move selection up / down (lists, tables, palettes).
* ``j`` / ``k`` — Move selection down / up (lists, tables, palettes).
* ``left`` / ``right`` / ``h`` / ``l`` — Move focus between panels
  (left rail <-> main <-> detail).
* ``Enter`` — Open the selected item / detail view.
* ``Esc`` — Go back / close overlay / leave search focus.
* ``/`` — Focus the current view's search/filter input.
* ``:`` — Open the command palette.
* ``?`` — Show context-sensitive help.
* ``Tab`` — Move focus to the next focusable element.
* ``g`` then ``o`` / ``i`` / ``f`` / ``t`` / ``e`` / ``T`` — Go to
  Overview / Investigations / Findings / Timeline / Evidence / Tools.
* ``q`` — Back or quit (context-dependent; quits from the shell).
* ``ctrl-q`` — Force quit (bypasses the in-progress-run prompt).
* ``ctrl-c`` — Quit the application.

List-screen bindings (applied when a list/table has focus):

* ``j`` / ``k`` — Move selection down / up one row.
* ``J`` / ``K`` — Move selection down / up one page.
* ``gg`` — Jump to the first row; ``G`` — jump to the last row.
* ``f`` — Focus the search input.
* ``s`` — Cycle the sort field.
* ``c`` — Clear the current filter/sort.
* ``r`` — Refresh the current view from the core APIs.

Detail-screen bindings:

* ``Esc`` — Return to the list / close the detail panel.
* ``e`` — (Evidence) Verify the evidence hash integrity.
* ``x`` — (Evidence) Export the selected evidence item.
* ``u`` — (Findings) Cycle the investigation status (new -> triaged -> ...).
* ``y`` — (Findings) Copy the finding ID to the clipboard.

Note: ``gg`` / ``G`` and the ``g`` prefix sequence share the ``g`` key. After
pressing ``g`` the app waits briefly for a second key (``o``/``i``/``f``/``t``/
``e``/``T``); if none arrives, ``g`` is treated as a no-op (top-of-list is
reached via ``gg`` only when bound on a focused list).
"""

from __future__ import annotations

# Canonical binding list mirrored in ``MacSOCApp.BINDINGS``. Kept here so the
# footer hints and documentation stay in sync with the implementation.
# Each entry: (key, action, label).

GLOBAL_BINDINGS = [
    ("up", "cursor_up", "Up"),
    ("down", "cursor_down", "Down"),
    ("j", "cursor_down", "Down"),
    ("k", "cursor_up", "Up"),
    ("left", "focus_panel_left", "Panel left"),
    ("right", "focus_panel_right", "Panel right"),
    ("h", "focus_panel_left", "Panel left"),
    ("l", "focus_panel_right", "Panel right"),
    ("enter", "open_selected", "Open detail"),
    ("escape", "pop_overlay", "Back / close overlay"),
    ("/", "focus_search", "Search"),
    (":", "open_command_palette", "Commands"),
    ("?", "show_help", "Help"),
    ("tab", "focus_next", "Next focus"),
    ("q", "back_or_quit", "Back / quit"),
    ("ctrl+q", "force_quit", "Force quit"),
    ("ctrl+c", "quit", "Quit"),
]

# ``g`` prefix sequence targets (handled by ``MacSOCApp.on_key`` rather than a
# static binding, because Textual bindings are single-key/chord only).
GOTO_TARGETS = {
    "o": ("show_overview", "Overview"),
    "i": ("show_investigations", "Investigations"),
    "f": ("show_findings", "Findings"),
    "t": ("show_timeline", "Timeline"),
    "e": ("show_evidence", "Evidence"),
    "T": ("show_tools", "Tools"),
}

LIST_BINDINGS = [
    ("j", "cursor_down", "Down"),
    ("k", "cursor_up", "Up"),
    ("J", "cursor_page_down", "Page down"),
    ("K", "cursor_page_up", "Page up"),
    ("gg", "cursor_top", "Top"),
    ("G", "cursor_bottom", "Bottom"),
    ("f", "focus_search", "Filter"),
    ("s", "cycle_sort", "Sort"),
    ("c", "clear_filter", "Clear filter"),
    ("r", "refresh_view", "Refresh"),
]

DETAIL_BINDINGS = [
    ("escape", "pop_overlay", "Back"),
    ("e", "verify_evidence", "Verify hash"),
    ("x", "export_evidence", "Export evidence"),
    ("u", "cycle_status", "Cycle status"),
    ("y", "copy_finding_id", "Copy ID"),
]

# Keys that are part of the ``g`` prefix sequence and therefore are NOT bound
# as standalone global actions (they route through the goto handler instead).
GOTO_KEYS = set(GOTO_TARGETS)

__all__ = [
    "DETAIL_BINDINGS",
    "GLOBAL_BINDINGS",
    "GOTO_KEYS",
    "GOTO_TARGETS",
    "LIST_BINDINGS",
]
