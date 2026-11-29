"""Investigation actions panel — actions available for the selected entity."""

from __future__ import annotations

from textual.containers import VerticalScroll
from textual.widgets import Button, Static

from ...design import AMBER, DARK_PANEL_BG, GUMMY_PINK, PHOSPHOR, TEXT_MUTED, TEXT_PRIMARY
from ...state.app_state import AppState


class ActionsPanel(VerticalScroll):
    """Actions available for the current investigation entity."""

    DEFAULT_CSS = """
    ActionsPanel {
        background: $panel;
        border: solid $border;
        padding: 1 2;
        height: 1fr;
        color: $text-primary;
    }
    .actions-title {
        color: $accent;
        text-style: bold;
    }
    """

    def __init__(self, state: AppState) -> None:
        super().__init__()
        self._state = state
        self._body: Static | None = None

    def compose(self):
        self._body = Static(id="actions-body")
        yield self._body

    def refresh_view(self) -> None:
        inv = self._state.investigation
        if not inv.active:
            self._body.update("Select an entity to see available actions.")
            self._remove_action_buttons()
            return
        lines = [f"Actions for {inv.entity_type or 'entity'} {inv.entity_id or '—'}:", ""]
        actions = self._actions_for(inv.entity_type)
        if not actions:
            lines.append("No context-specific actions available.")
        self._body.update("\n".join(lines))
        self._rebuild_action_buttons(actions)

    def _remove_action_buttons(self) -> None:
        for child in list(self.children):
            if child is not self._body:
                child.remove()

    def _rebuild_action_buttons(self, actions: list[tuple[str, str]]) -> None:
        self._remove_action_buttons()
        for label, action_id in actions:
            self.mount(Button(label, id=f"action-{action_id}", variant="default"))

    def _actions_for(self, entity_type: str | None) -> list[tuple[str, str]]:
        common = [
            ("Add to investigation", "add"),
            ("Clear investigation", "clear"),
        ]
        specific = {
            "process": [("Inspect executable", "inspect-exe"), ("Inspect parent", "inspect-parent")],
            "file": [("Verify hash", "verify-hash"), ("Inspect file", "inspect-file")],
            "connection": [("Inspect connection", "inspect-conn")],
            "application": [("Inspect application", "inspect-app")],
            "extension": [("Inspect extension", "inspect-ext")],
            "user": [("Inspect user account", "inspect-user")],
            "persistence": [("Inspect persistence item", "inspect-persistence")],
        }
        return specific.get(entity_type or "", []) + common

    def on_button_pressed(self, event: Button.Pressed) -> None:
        state = self._state
        action_id = event.button.id.replace("action-", "") if event.button.id else ""
        if action_id == "clear":
            state.clear_investigation()
        elif action_id == "add":
            state.notify("Already part of the active investigation.", timeout=2)
        else:
            state.notify(
                f"Action '{action_id}' for {state.investigation.entity_type}.",
                timeout=2,
            )
        self.refresh_view()
        self.app.query_one("DetailPanel").refresh_view()


__all__ = ["ActionsPanel"]
