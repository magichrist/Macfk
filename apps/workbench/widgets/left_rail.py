"""Left rail workspace navigation and contextual detail panel for the shell."""

from __future__ import annotations

from textual.containers import Horizontal, VerticalScroll
from textual.reactive import reactive
from textual.widgets import Static

from ..design import AMBER, DARK_PANEL_BG, DEEP_PANEL_BG, GUMMY_PINK, PHOSPHOR, SELECTED_BG, TEXT_MUTED, TEXT_PRIMARY
from ..state.app_state import AppState

# Ordered workspace areas: (key, label, goto key).
AREAS = [
    ("overview", "Overview", "o"),
    ("investigations", "Investigations", "i"),
    ("findings", "Findings", "f"),
    ("timeline", "Timeline", "t"),
    ("evidence", "Evidence", "e"),
    ("tools", "Tools", "T"),
]


class LeftRail(Static):
    """Workspace navigation rail listing the six primary areas.

    The active area is highlighted with an amber border. Items are focusable so
    ``Tab`` can move into the rail and ``Enter`` switches to the chosen area.
    """

    DEFAULT_CSS = """
    LeftRail {
        width: 22;
        background: $panel;
        border-right: solid $border;
        padding: 1 0;
        color: $text-primary;
    }
    .area-item {
        height: 3;
        padding: 0 1;
        color: $text-muted;
    }
    .area-item.-active {
        color: $text-primary;
        text-style: bold;
        background: $selected;
        border-left: tall $accent;
    }
    .area-item:focus {
        border: tall $accent;
        background: $selected;
    }
    .rail-title {
        color: $accent;
        text-style: bold;
        padding: 0 1 1 1;
    }
    .rail-hint {
        color: $text-muted;
        padding: 1 1;
        text-style: italic;
    }
    """

    def __init__(self, state: AppState, **kwargs) -> None:
        super().__init__(**kwargs)
        self._state = state
        self._active_area: str = state.current_view
        self._item_widgets: dict[str, Static] = {}
        self.can_focus = True

    def compose(self):
        yield Static("WORKSPACE", classes="rail-title")
        for _key, label, _goto in AREAS:
            item = Static(label, classes="area-item")
            item.can_focus = True
            self._item_widgets[_key] = item
            yield item
        yield Static("OPERATIONS", classes="rail-title")
        for label in ("Process", "Network", "Persistence", "Malware"):
            yield Static(label, classes="rail-hint")

    def on_mount(self) -> None:
        self._refresh()

    def set_active(self, area: str) -> None:
        self._active_area = area
        self._refresh()

    def _refresh(self) -> None:
        for area, item in self._item_widgets.items():
            if area == self._active_area:
                item.add_class("-active")
            else:
                item.remove_class("-active")


class DetailPanel(VerticalScroll):
    """Contextual detail panel (right side).

    Shows entity relationships, evidence and actions for the selected
    investigation entity. Hidden until an investigation is active.
    """

    DEFAULT_CSS = """
    DetailPanel {
        width: 1fr;
        background: $panel;
        border-left: solid $border;
        padding: 1 2;
        display: none;
    }
    DetailPanel.-visible {
        display: block;
    }
    .detail-title {
        color: $accent;
        text-style: bold;
    }
    .detail-section {
        padding: 1 0;
    }
    """

    def __init__(self, state: AppState, **kwargs) -> None:
        super().__init__(**kwargs)
        self._state = state
        self._body: Static | None = None

    def compose(self):
        self._body = Static(id="detail-body")
        yield self._body

    def refresh_view(self) -> None:
        inv = self._state.investigation
        if not inv.active:
            self.remove_class("-visible")
            self.display = False
            self._body.update("No entity under investigation.")
            return
        self.add_class("-visible")
        self.display = True
        counts = {
            "files": len(inv.related_files),
            "network": len(inv.related_network),
            "persistence": len(inv.related_persistence),
            "users": len(inv.related_users),
            "events": len(inv.related_events),
            "findings": len(inv.related_findings),
            "evidence": len(inv.evidence_references),
        }
        lines = [
            f"Entity: {inv.entity_type or '—'} | {inv.entity_id or '—'}",
            f"Name: {inv.entity_name or '—'}",
            "",
            "Related:",
        ]
        for key in ("files", "network", "persistence", "users", "events", "findings", "evidence"):
            lines.append(f"  {key}: {counts[key]}")
        self._body.update("\n".join(lines))

    def show_entity(self) -> None:
        self.refresh_view()


__all__ = ["AREAS", "DetailPanel", "LeftRail"]
