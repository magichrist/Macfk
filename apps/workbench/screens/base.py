"""Base screen and shared helpers for workbench screens.

Screens access shared state through ``self.app.state`` (an :class:`AppState`)
and navigate via ``self.app.switch_screen("name")``. Every screen composes a
header, its own content, and a footer so the app is keyboard-navigable from any
view.
"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.screen import Screen
from textual.widgets import Static

from ..widgets.common import EmptyState, FooterBar, HeaderBar


class BaseScreen(Screen):
    """Base class: header + content + footer, plus navigation helpers."""

    # Subclasses set this to the view name reported in the footer.
    view_name: str = "view"

    def compose(self) -> ComposeResult:
        yield HeaderBar(self.app.state)
        yield from self.content()
        yield FooterBar(self.app.state)

    def content(self) -> ComposeResult:
        """Subclasses override to yield their view-specific widgets."""
        yield Static(f"{self.view_name} content not implemented", id="empty-state")

    # ------------------------------------------------------------------ navigation
    def switch_view(self, name: str) -> None:
        """Switch to a named workbench screen."""
        self.app.switch_screen(name)

    def push_detail(self, screen: Screen) -> None:
        """Push a detail screen on top of the current one (Esc to return)."""
        self.app.push_screen(screen)

    def refresh_footer(self) -> None:
        """Ask the footer bar to re-render its status line."""
        try:
            footer = self.query_one(FooterBar)
            footer._refresh()
        except Exception:
            pass

    def show_empty(self, empty: EmptyState, message: str) -> None:
        empty.show(message)

    def hide_empty(self, empty: EmptyState) -> None:
        empty.hide()


__all__ = ["BaseScreen"]
