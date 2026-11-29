"""Investigation evidence panel — evidence references for the selected entity."""

from __future__ import annotations

from textual.widgets import Static

from ...design import AMBER, DARK_PANEL_BG, GUMMY_PINK, PHOSPHOR, TEXT_MUTED, TEXT_PRIMARY
from ...state.app_state import AppState


class EvidencePanel(Static):
    """Evidence referenced by the current investigation entity."""

    DEFAULT_CSS = """
    EvidencePanel {
        background: $panel;
        border: solid $border;
        padding: 1 2;
        height: 1fr;
        color: $text-primary;
    }
    .evidence-title {
        color: $accent;
        text-style: bold;
    }
    .evidence-empty {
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
        lines = ["Evidence references:", ""]
        if not inv.evidence_references:
            lines.append("No evidence referenced by this entity.")
        else:
            for ref in inv.evidence_references:
                lines.append(f"  - {ref}")
        self.update("\n".join(lines))


__all__ = ["EvidencePanel"]
