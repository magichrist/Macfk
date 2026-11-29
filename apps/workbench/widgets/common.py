"""Common widgets shared across workbench screens and the persistent shell."""

from __future__ import annotations

from textual.containers import Horizontal
from textual.reactive import reactive
from textual.widgets import Static

from ..design import AMBER, DEEP_PANEL_BG, DARK_PANEL_BG, GUMMY_PINK, PHOSPHOR, TEXT_MUTED, TEXT_PRIMARY
from ..state.app_state import AppState


class HeaderBar(Static):
    """Top application bar showing the app name, locality indicator and counts.

    Displays "MACSOC", the locality indicator (LOCAL / macOS / ARM64 / READ
    ONLY), the open findings count and the active monitor count. Read from
    ``self.app.state`` so it stays in sync as investigations and runs progress.
    """

    DEFAULT_CSS = """
    HeaderBar {
        height: 3;
        background: $surface;
        color: $text-primary;
        border-bottom: solid $border;
        content-align: left middle;
        padding: 0 1;
        text-style: bold;
    }
    """

    def __init__(self, state: AppState, **kwargs) -> None:
        super().__init__(**kwargs)
        self._state = state
        self.refresh_view()

    def refresh_view(self) -> None:
        state = self._state
        inv = state.investigation
        open_findings = state.open_findings_count()
        entity = ""
        if inv.active and inv.entity_name:
            entity = f"  |  {inv.entity_type}:{inv.entity_id}"
        self.update(
            f"MACSOC  ● LOCAL  ● macOS ARM64  ● READ ONLY"
            f"  |  OPEN FINDINGS: {open_findings:02d}"
            f"  |  ACTIVE MONITORS: 00{entity}"
        )


class FooterBar(Static):
    """Bottom status bar showing contextual key hints, busy state and scope."""

    DEFAULT_CSS = """
    FooterBar {
        height: 3;
        background: $surface;
        color: $text-muted;
        border-top: solid $border;
        content-align: left middle;
        padding: 0 1;
    }
    """

    def __init__(self, state: AppState, **kwargs) -> None:
        super().__init__(**kwargs)
        self._state = state
        self._refresh()

    def refresh_view(self) -> None:
        """Public refresh so the shell can redraw the footer on state changes."""
        self._refresh()

    def _refresh(self) -> None:
        state = self._state
        busy = " [RUNNING]" if state.launch_busy else ""
        inv = state.investigation
        scope = f"  |  INVESTIGATION: {inv.entity_type}:{inv.entity_id}" if inv.active else ""
        hints = self._hints(state)
        self.update(f"{hints}{busy}{scope}   |   q: quit")

    def _hints(self, state: AppState) -> str:
        inv = state.investigation
        if inv.active:
            return "[ / ] Search   [ : ] Commands   [ ? ] Help   [ Esc ] Back   [ q ] Quit"
        return "[ / ] Search   [ : ] Commands   [ ? ] Help   [ g o/i/f/t/e/T ] Goto   [ q ] Quit"


class EmptyState(Static):
    """Shown when a list has no results; explains why instead of being blank."""

    def __init__(self, message: str = "No results match the current filters.") -> None:
        super().__init__(message, id="empty-state")
        self.display = False

    def show(self, message: str | None = None) -> None:
        if message is not None:
            self.update(message)
        self.display = True

    def hide(self) -> None:
        self.display = False


class KeyHint(Static):
    """A single keybinding hint rendered in the footer/help."""

    def __init__(self, key: str, action: str) -> None:
        super().__init__(f"{key:>4}  {action}")
        self.add_class("key-hint")


__all__ = ["EmptyState", "FooterBar", "HeaderBar", "KeyHint"]
