"""Investigation entity panel — summary of the selected entity."""

from __future__ import annotations

from textual.reactive import reactive
from textual.widgets import Static

from ...design import AMBER, DARK_PANEL_BG, GUMMY_PINK, PHOSPHOR, TEXT_MUTED, TEXT_PRIMARY
from ...state.app_state import AppState


class EntityPanel(Static):
    """Summary of the currently selected investigation entity."""

    DEFAULT_CSS = """
    EntityPanel {
        background: $panel;
        border: solid $border;
        padding: 1 2;
        height: 1fr;
        color: $text-primary;
    }
    .entity-title {
        color: $accent;
        text-style: bold;
    }
    .entity-field {
        padding: 0 0 1 0;
    }
    .entity-empty {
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
            self.update(
                "No entity under investigation.\n"
                "Select a finding, module, timeline entry or evidence item to begin."
            )
            self.add_class("entity-empty")
            return
        self.remove_class("entity-empty")
        lines = [
            f"Entity type: {inv.entity_type or '—'}",
            f"Entity id:   {inv.entity_id or '—'}",
            f"Name:        {inv.entity_name or '—'}",
            "",
            "Entity data:",
        ]
        if inv.entity_data:
            for key, value in inv.entity_data.items():
                lines.append(f"  {key}: {value}")
        else:
            lines.append("  —")
        lines += [
            "",
            "Breadcrumb:",
        ]
        if inv.breadcrumb:
            for step in inv.breadcrumb:
                lines.append(
                    f"  {step.get('entity_type','?')}:{step.get('entity_id','?')}"
                )
        else:
            lines.append("  —")
        self.update("\n".join(lines))


__all__ = ["EntityPanel"]
