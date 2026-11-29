"""Base class for the six workbench areas.

Each area is a :class:`~textual.widget.Widget` that is mounted into the
persistent shell's main content region (it is *not* a standalone
:class:`~textual.screen.Screen`). Areas read from and write to
``self.app.state``, including the shared :class:`InvestigationContext`.

Subclasses implement :meth:`content` and may override :meth:`table`,
:meth:`search_input` and :meth:`primary_focus_target` so the shell can drive
keyboard navigation and cursor movement.
"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.widget import Widget
from textual.widgets import Static

from ..widgets.common import EmptyState


class BaseScreen(Widget):
    """Base area widget: a section title plus view-specific content."""

    view_name: str = "view"

    def compose(self) -> ComposeResult:
        yield Static(self.view_name.title(), classes="section-title")
        yield from self.content()

    def content(self) -> ComposeResult:
        """Subclasses override to yield their view-specific widgets."""
        yield Static("Area not implemented", id="empty-state")

    # ------------------------------------------------------------------ navigation hooks used by the shell
    def table(self):
        """Return the primary DataTable (if any) for cursor movement."""
        return None

    def search_input(self):
        """Return the search Input (if any) for ``/`` and ``f``."""
        return None

    def primary_focus_target(self):
        """Return the widget to focus when this area is shown."""
        return None

    # ------------------------------------------------------------------ public API (mirrors the old screen contract)
    def refresh_view(self) -> None:
        """Re-render from current state (called by the shell on show / refresh)."""

    def open_selected(self) -> None:
        """Open the selected item's detail (write into the investigation context)."""

    def apply_filters(self) -> None:
        """Apply current filter controls to the view."""

    def clear_filters(self) -> None:
        """Clear all filters and re-render."""

    def cycle_sort(self) -> None:
        """Cycle the sort field."""

    def show_empty(self, empty: EmptyState, message: str | None = None) -> None:
        empty.show(message)

    def hide_empty(self, empty: EmptyState) -> None:
        empty.hide()


__all__ = ["BaseScreen"]
