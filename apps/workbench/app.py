"""MacSOC workbench Textual application (agent-02 — Workbench UI).

The app owns the widget tree, global keybindings, screen navigation and all
styling. Per the TUI-Maker contract, **all CSS lives in ``MacSOCApp.CSS``**
(widget-level ``CSS`` is ignored by Textual) and the blue theme variables are
overridden with the MacSOC 'Female Cyber Space' palette.

The app holds an :class:`AppState` wrapping a :class:`CoreAPI`; all screens read
state through ``self.app.state``. It performs no security collection logic.
"""

from __future__ import annotations

from textual.app import App, ComposeResult
from textual.widgets import Footer, Header

from .design import (
    AMBER,
    DARK_PANEL_BG,
    DEEP_PANEL_BG,
    FEMME_PINK,
    GUMMY_LIGHT_PINK,
    GUMMY_PINK,
    GUMMY_RED,
    HOVER_BG,
    PHOSPHOR,
    SELECTED_BG,
    TEXT_MUTED,
    TEXT_PRIMARY,
    YELLOW,
)
from .keybindings import GLOBAL_BINDINGS
from .screens.evidence import EvidenceScreen
from .screens.findings import FindingsScreen

# Imported for registration in SCREENS (kept explicit so every screen is
# accounted for in one place).
from .screens.overview import OverviewScreen
from .screens.reports import ReportsScreen
from .screens.settings import SettingsScreen
from .screens.timeline import TimelineScreen
from .screens.tools import ToolsScreen
from .state.app_state import AppState


class MacSOCApp(App):
    """Keyboard-driven security workbench application."""

    # All styling in App.CSS (TUI-Maker rule §3) so palette constants interpolate.
    CSS = f"""
    Screen {{
        layout: vertical;
        background: {DEEP_PANEL_BG};
        color: {TEXT_PRIMARY};
    }}
    #app-container {{ layout: vertical; height: 1fr; }}
    Header {{
        background: {DARK_PANEL_BG};
        color: {TEXT_PRIMARY};
        border-bottom: solid {GUMMY_PINK};
    }}
    Footer {{
        background: {DARK_PANEL_BG};
        color: {TEXT_MUTED};
        border-top: solid {GUMMY_PINK};
    }}
    #header {{
        height: 3;
        background: {DARK_PANEL_BG};
        color: {TEXT_PRIMARY};
        content-align: left middle;
        padding: 0 1;
        text-style: bold;
        border-bottom: solid {GUMMY_PINK};
    }}
    #title {{ text-style: bold; color: {PHOSPHOR}; }}
    #subtitle {{ color: {GUMMY_LIGHT_PINK}; text-style: italic; }}
    #view-tabs {{
        height: 3;
        background: {DARK_PANEL_BG};
        color: {TEXT_PRIMARY};
        border-bottom: solid {GUMMY_PINK};
    }}
    .section-title {{
        color: {PHOSPHOR};
        background: {SELECTED_BG};
        text-style: bold;
        padding: 0 1;
    }}
    .hint {{ color: {GUMMY_LIGHT_PINK}; }}
    #main {{ height: 1fr; padding: 1 1; background: {DEEP_PANEL_BG}; }}
    #footer {{
        height: 3;
        background: {DARK_PANEL_BG};
        color: {TEXT_MUTED};
        content-align: left middle;
        padding: 0 1;
        border-top: solid {GUMMY_PINK};
    }}
    #help-overlay {{
        layer: above;
        align: center middle;
        width: 80;
        height: 24;
        background: {DARK_PANEL_BG};
        border: thick {GUMMY_PINK};
        padding: 1 2;
        color: {TEXT_PRIMARY};
    }}
    DataTable {{
        background: {DEEP_PANEL_BG};
        color: {TEXT_PRIMARY};
        border: solid {GUMMY_PINK};
        scrollbar-background: {DARK_PANEL_BG};
        scrollbar-color: {AMBER};
    }}
    DataTable:focus {{ border: tall {AMBER}; }}
    DataTable > .datatable--cursor {{
        background: {SELECTED_BG};
        color: {YELLOW};
    }}
    DataTable > .datatable--hover {{
        background: {HOVER_BG};
        color: {YELLOW};
    }}
    VerticalScroll {{ background: {DEEP_PANEL_BG}; }}
    Input, Select, Button {{
        background: {DARK_PANEL_BG};
        color: {TEXT_PRIMARY};
        border: solid {GUMMY_PINK};
    }}
    Input:focus, Select:focus, Button:focus {{ border: tall {AMBER}; }}
    Button:hover {{ background: {FEMME_PINK}; color: {DEEP_PANEL_BG}; }}
    .focused {{ border: tall {AMBER}; background: {DARK_PANEL_BG}; }}
    Button:focus,
    Input:focus,
    DataTable:focus,
    Select:focus,
    Checkbox:focus {{
        border: tall {AMBER};
        background: {DARK_PANEL_BG};
    }}
    #detail-panel {{
        background: {DARK_PANEL_BG};
        border: solid {GUMMY_PINK};
        padding: 1 2;
        height: 1fr;
        width: 1fr;
    }}
    /* Severity badges: icon + text, colour supplementary only. */
    .severity-badge {{
        padding: 0 1;
        text-style: bold;
        color: {TEXT_PRIMARY};
        border: round {GUMMY_PINK};
    }}
    .severity-badge.critical {{ background: {GUMMY_RED}; color: {DEEP_PANEL_BG}; }}
    .severity-badge.high {{ background: {GUMMY_RED}; color: {TEXT_PRIMARY}; }}
    .severity-badge.medium {{ background: {AMBER}; color: {DEEP_PANEL_BG}; }}
    .severity-badge.low {{ background: {SELECTED_BG}; color: {YELLOW}; }}
    .severity-badge.info {{ background: {DARK_PANEL_BG}; color: {PHOSPHOR}; }}
    .running-row {{ background: {DARK_PANEL_BG}; }}
    .running-row .spinner {{ color: {AMBER}; }}
    .opt-in-toggle {{ color: {AMBER}; text-style: bold; }}
    .setting-row {{ height: 3; padding: 0 1; }}
    .setting-row:focus {{ background: {DARK_PANEL_BG}; border: tall {AMBER}; }}
    #empty-state {{
        align: center middle;
        color: {TEXT_MUTED};
        text-style: italic;
    }}
    """

    # Named screens installed at startup. switch_screen(name) shows one.
    SCREENS = {
        "overview": OverviewScreen,
        "tools": ToolsScreen,
        "findings": FindingsScreen,
        "timeline": TimelineScreen,
        "evidence": EvidenceScreen,
        "reports": ReportsScreen,
        "settings": SettingsScreen,
    }

    BINDINGS = list(GLOBAL_BINDINGS)

    # TUI-Maker focus model: focus the primary explorer on startup, NOT search.
    # NOTE: AUTO_FOCUS cannot target a screen-specific id in a multi-screen app
    # (it resolves before the screen is mounted), so on_mount schedules it.

    # Per-screen focus targets, queried by id so screens stay simple widgets.
    SEARCH_IDS = (
        "#findings-search",
        "#tools-search",
        "#timeline-source",
        "#evidence-source",
        "#reports-title",
    )
    TABLE_IDS = (
        "#overview-findings",
        "#overview-modules",
        "#tools-table",
        "#findings-table",
        "#timeline-table",
        "#evidence-table",
        "#settings-permissions",
    )

    def __init__(self, state: AppState) -> None:
        super().__init__()
        self.state = state

    def get_css_variables(self) -> dict[str, str]:
        """Override Textual's blue theme with the MacSOC palette (no blue)."""
        variables = super().get_css_variables()
        variables.update(
            {
                "primary": AMBER,
                "secondary": "#ff5fa2",
                "accent": PHOSPHOR,
                "warning": YELLOW,
                "error": GUMMY_RED,
                "success": PHOSPHOR,
                "background": DEEP_PANEL_BG,
                "surface": DARK_PANEL_BG,
                "panel": DARK_PANEL_BG,
                "border": AMBER,
                "border-blurred": "#4a3a20",
                "block-cursor-background": SELECTED_BG,
                "block-cursor-foreground": YELLOW,
                "block-cursor-text-style": "bold",
                "scrollbar": "#6b4a17",
                "scrollbar-active": AMBER,
                "input-cursor-background": YELLOW,
                "input-cursor-foreground": DEEP_PANEL_BG,
                "text-accent": YELLOW,
                "text-primary": TEXT_PRIMARY,
                "text-secondary": TEXT_MUTED,
            }
        )
        return variables

    # ------------------------------------------------------------------ lifecycle
    def compose(self) -> ComposeResult:
        yield Header()
        yield Footer()

    def on_mount(self) -> None:
        # Open on the Tools catalog so the module list is visible immediately
        # instead of hiding it behind the Overview dashboard (press 1-7 to
        # switch views; the Overview still shows posture/counts).
        self.state.current_view = "tools"
        # push_screen (not switch_screen) because Textual boots with a default
        # screen that carries no result callback; switch_screen would pop it
        # and raise. push_screen leaves the default screen beneath.
        self.push_screen("tools")
        self.title = "MacSOC Workbench"
        # Focus the primary table after the pushed screen is mounted. Avoid
        # AUTO_FOCUS (resolves before multi-screen mount) and bare set_timer(0)
        # (can fire before the screen installs in the test harness).
        self.call_after_refresh(self.action_focus_explorer)

    # ------------------------------------------------------------------ focus model
    def _first_present(self, ids: tuple[str, ...]):
        """Return the first queryable, focusable widget from ``ids`` on the screen."""
        for selector in ids:
            for widget in self.screen.query(selector):
                if widget.can_focus:
                    return widget
        return None

    def action_focus_explorer(self) -> None:
        """Focus the active screen's primary table (never auto-focus search)."""
        target = self._first_present(self.TABLE_IDS)
        if target is not None:
            self.set_focus(target)

    def action_focus_next(self) -> None:
        """Cycle focus between the search field and the primary table only."""
        search = self._first_present(self.SEARCH_IDS)
        table = self._first_present(self.TABLE_IDS)
        if search is None or table is None:
            return
        self.set_focus(table if self.focused is search else search)

    # ------------------------------------------------------------------ actions (global keybindings)
    def action_quit(self) -> None:
        if self.state.launch_busy:
            self.notify(
                "A module run is in progress. Press ctrl-q to force quit.", timeout=3
            )
            return
        self.exit()

    def action_force_quit(self) -> None:
        self.exit()

    def action_show_overview(self) -> None:
        self.state.current_view = "overview"
        self.switch_screen("overview")

    def action_show_tools(self) -> None:
        self.state.current_view = "tools"
        self.switch_screen("tools")

    def action_show_findings(self) -> None:
        self.state.current_view = "findings"
        self.switch_screen("findings")

    def action_show_timeline(self) -> None:
        self.state.current_view = "timeline"
        self.switch_screen("timeline")

    def action_show_evidence(self) -> None:
        self.state.current_view = "evidence"
        self.switch_screen("evidence")

    def action_show_reports(self) -> None:
        self.state.current_view = "reports"
        self.switch_screen("reports")

    def action_show_settings(self) -> None:
        self.state.current_view = "settings"
        self.switch_screen("settings")

    def action_focus_search(self) -> None:
        # `/` activates search explicitly; startup focus stays on the explorer.
        target = self._first_present(self.SEARCH_IDS)
        if target is not None:
            self.set_focus(target)
        else:
            self.notify("No searchable field on this screen.", timeout=2)

    def action_show_help(self) -> None:
        self.notify(
            "Keys: 1-7 views, / search, Tab cycle focus, Esc back, Enter detail, q quit.",
            timeout=4,
        )

    def action_pop_overlay(self) -> None:
        # Esc leaves an active search field (without clearing text) before
        # popping a pushed detail screen.
        focused = self.focused
        search = self._first_present(self.SEARCH_IDS)
        if search is not None and focused is search:
            table = self._first_present(self.TABLE_IDS)
            if table is not None:
                self.set_focus(table)
            return
        try:
            self.app.pop_screen()
        except Exception:
            pass

    def action_open_selected(self) -> None:
        screen = self.screen
        handler = getattr(screen, "open_selected", None)
        if handler is not None:
            handler()

    def action_refresh_view(self) -> None:
        screen = self.screen
        handler = getattr(screen, "refresh", None)
        if handler is not None:
            handler()
        else:
            self.notify("View refreshed.", timeout=2)

    def action_clear_filter(self) -> None:
        self.state.clear_filters()
        screen = self.screen
        handler = getattr(screen, "apply_filters", None)
        if handler is not None:
            handler()
        self.notify("Filters cleared.", timeout=2)

    def action_cycle_sort(self) -> None:
        screen = self.screen
        handler = getattr(screen, "cycle_sort", None)
        if handler is not None:
            handler()

    # ------------------------------------------------------------------ helpers used by screens
    def is_running(self, module_id: str) -> bool:
        return self.state.is_running(module_id)


__all__ = ["MacSOCApp"]
