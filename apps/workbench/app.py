"""MacSOC workbench Textual application (agent-02 — Workbench UI).

The app owns the widget tree, global keybindings, and screen navigation. It
holds an :class:`AppState` wrapping a :class:`CoreAPI`; all screens read state
through ``self.app.state``. The app performs no security collection logic itself
— it only presents and coordinates tools via the shared core APIs.
"""

from __future__ import annotations

from textual.app import App, ComposeResult
from textual.widgets import Footer, Header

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

    CSS_PATH = "css/app.css"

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

    def __init__(self, state: AppState) -> None:
        super().__init__()
        self.state = state

    # ------------------------------------------------------------------ lifecycle
    def compose(self) -> ComposeResult:
        yield Header()
        yield Footer()

    def on_mount(self) -> None:
        self.state.current_view = "overview"
        # push_screen (not switch_screen) because Textual boots with a default
        # screen that carries no result callback; switch_screen would pop it
        # and raise. push_screen leaves the default screen beneath and makes
        # overview the current view.
        self.push_screen("overview")
        self.title = "MacSOC Workbench"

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
        # Delegated to the active screen if it exposes a search focus target.
        screen = self.screen
        focus_target = getattr(screen, "search_focus_target", None)
        if focus_target is not None:
            self.focus(focus_target)
        else:
            self.notify("No searchable field on this screen.", timeout=2)

    def action_show_help(self) -> None:
        # Placeholder: a help overlay can be wired here without changing core.
        self.notify(
            "Keybinding help: 1-7 views, / search, Esc back, q quit.", timeout=4
        )

    def action_pop_overlay(self) -> None:
        # Pop a pushed detail screen, or do nothing on a top-level screen.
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
