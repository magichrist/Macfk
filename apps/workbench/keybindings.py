"""Global keybinding reference for the MacSOC workbench TUI.

Every keyboard binding wired into :class:`apps.workbench.app.MacSOCApp` is
documented here. This file is the single source of truth for the key map and is
referenced by the help screen / bindings panel. Bindings are intentionally
orthogonal so the app is fully operable without a mouse.

Modifier key names follow Textual's convention (e.g. ``ctrl-c``, ``shift-enter``).

Global bindings (available on every screen):

* ``q`` — Quit the application (prompts if a module run is in progress).
* ``1`` — Open the Overview screen.
* ``2`` — Open the Tools catalog screen.
* ``3`` — Open the Findings screen.
* ``4`` — Open the Timeline screen.
* ``5`` — Open the Evidence screen.
* ``6`` — Open the Reports screen.
* ``7`` — Open the Settings screen.
* ``/`` — Focus the current screen's search/filter input.
* ``?`` — Open the keybinding help overlay.
* ``Esc`` — Close the active overlay / pop a detail screen back to its list.
* ``Enter`` — Open the selected item's detail view.
* ``Tab`` / ``Shift-Tab`` — Move focus to the next / previous focusable widget.
* ``ctrl-q`` — Force quit (bypasses the in-progress-run prompt).
* ``ctrl-c`` — Quit the application.

List-screen bindings (applied when a list/table has focus):

* ``j`` / ``k`` — Move selection down / up one row.
* ``J`` / ``K`` — Move selection down / up one page.
* ``gg`` — Jump to the first row; ``G`` — jump to the last row.
* ``f`` — Start typing a search filter (focuses the search input).
* ``s`` — Cycle the sort field.
* ``c`` — Clear the current filter/sort.
* ``r`` — Refresh the current view from the core APIs.

Detail-screen bindings:

* ``Esc`` — Return to the list.
* ``e`` — (Evidence detail) Verify the evidence hash integrity.
* ``x`` — (Evidence detail) Export the selected evidence item.
* ``u`` — (Findings detail) Cycle the investigation status (new → triaged → ...).
* ``y`` — (Findings detail) Copy the finding ID to the clipboard.

Execution (tools) screen bindings:

* ``Enter`` — Launch the selected module.
* ``ctrl-c`` (on a running row) — Request cancellation of the running module.

Reports screen bindings:

* ``Enter`` — Generate/export the selected report type.
"""

# Canonical binding list mirrored in ``MacSOCApp.BINDINGS``. Kept here so the
# help panel and documentation stay in sync with the implementation.
GLOBAL_BINDINGS = [
    ("q", "quit", "Quit"),
    ("1", "show_overview", "Overview"),
    ("2", "show_tools", "Tools"),
    ("3", "show_findings", "Findings"),
    ("4", "show_timeline", "Timeline"),
    ("5", "show_evidence", "Evidence"),
    ("6", "show_reports", "Reports"),
    ("7", "show_settings", "Settings"),
    ("/", "focus_search", "Search"),
    ("?", "show_help", "Keybinding help"),
    ("escape", "pop_overlay", "Back / close overlay"),
    ("enter", "open_selected", "Open detail"),
    ("tab", "focus_next", "Next focus"),
    ("shift+tab", "focus_previous", "Previous focus"),
    ("ctrl+q", "force_quit", "Force quit"),
    ("ctrl+c", "quit", "Quit"),
]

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

EXECUTION_BINDINGS = [
    ("enter", "launch_module", "Launch module"),
]

REPORTS_BINDINGS = [
    ("enter", "export_report", "Export report"),
]

__all__ = [
    "DETAIL_BINDINGS",
    "EXECUTION_BINDINGS",
    "GLOBAL_BINDINGS",
    "LIST_BINDINGS",
    "REPORTS_BINDINGS",
]
