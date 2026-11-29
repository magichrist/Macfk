"""Investigation relationships panel — related entities tree."""

from __future__ import annotations

from textual.widgets import Static

from ...design import AMBER, DARK_PANEL_BG, GUMMY_PINK, PHOSPHOR, TEXT_MUTED, TEXT_PRIMARY
from ...state.app_state import AppState


class RelationshipsPanel(Static):
    """Related entities for the selected investigation entity."""

    DEFAULT_CSS = """
    RelationshipsPanel {
        background: $panel;
        border: solid $border;
        padding: 1 2;
        height: 1fr;
        color: $text-primary;
    }
    .relationships-title {
        color: $accent;
        text-style: bold;
    }
    .relationships-empty {
        color: $text-muted;
        text-style: italic;
        padding: 1 2;
    }
    """

    def __init__(self, state: AppState) -> None:
        super().__init__()
        self._state = state

    def refresh_view(self) -> None:
        inv = self._state.investigation
        if not inv.active:
            self.update("No entity under investigation.")
            return
        lines = ["Related entities:", ""]
        collections = [
            ("Files", inv.related_files),
            ("Network connections", inv.related_network),
            ("Persistence items", inv.related_persistence),
            ("Users", inv.related_users),
            ("Events", inv.related_events),
            ("Findings", inv.related_findings),
        ]
        any_items = False
        for label, items in collections:
            lines.append(f"{label} ({len(items)}):")
            if items:
                any_items = True
                for item in items[:8]:
                    if isinstance(item, dict):
                        lines.append(f"  - {item.get('type','?')}:{item.get('id','?')}")
                    else:
                        lines.append(f"  - {item}")
            else:
                lines.append("  —")
            lines.append("")
        if not any_items and not inv.breadcrumb:
            lines.append("No related entities collected yet.")
        self.update("\n".join(lines))


__all__ = ["RelationshipsPanel"]
