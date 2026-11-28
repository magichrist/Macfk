"""Settings screen (First.md §11–12, T-02-09).

Local-only settings, permission explanations, retention configuration view, and
opt-in toggles clearly marked. No setting silently enables external uploads;
external threat intelligence is opt-in only.
"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Checkbox, DataTable, Input, Static

from ..screens.base import BaseScreen


class SettingsScreen(BaseScreen):
    """Local-only settings and permission explanations."""

    view_name = "settings"

    def __init__(self) -> None:
        super().__init__()
        self._retention = Input(
            placeholder="Retention days (e.g. 90)", id="settings-retention"
        )
        self._threat_intel = Checkbox(
            "Enable external threat-intel lookups (opt-in)", id="settings-threat-intel"
        )
        self._status = Static(id="settings-status")

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="settings-body"):
            yield Static("Settings", classes="section-title")
            yield Static(
                "MacSOC is local-first. Data stays on this machine unless you "
                "explicitly opt in below. No setting silently enables uploads.",
                classes="hint",
            )
            yield Static("Data & Retention", classes="section-title")
            yield Horizontal(
                self._retention,
                Checkbox(
                    "Apply retention and purge old runs", id="settings-retention-enable"
                ),
                id="settings-retention-row",
            )
            yield Static(
                "External Threat Intelligence (opt-in only)", classes="section-title"
            )
            yield self._threat_intel
            yield Static(
                "When enabled, only indicator hashes are sent to configured "
                "providers; files are never auto-uploaded.",
                classes="hint",
            )
            yield Static("Permission Explanations", classes="section-title")
            yield Static(
                "Level 0: user-level, no elevation.  "
                "Level 1: optional root.  "
                "Level 2: user-granted privacy access (Full Disk Access, TCC).  "
                "Level 3: native system extension (Endpoint Security, Network Extension).",
                classes="hint",
            )
            yield DataTable(id="settings-permissions", zebra_stripes=True)
            yield self._status

    def on_mount(self) -> None:
        self._table = self.query_one("#settings-permissions", DataTable)
        self._table.add_columns("Permission", "Level", "Explanation", "Granted")
        self._load_permissions()
        self.refresh_view()

    def _load_permissions(self) -> None:
        state = self.app.state
        core = state.core
        perms = [
            ("root", "1 — optional root", "System-wide inspection operations", False),
            (
                "full_disk_access",
                "2 — user-granted privacy",
                "Protected filesystem and log artifacts",
                False,
            ),
            (
                "tcc:contacts",
                "2 — user-granted privacy",
                "Contacts database access",
                False,
            ),
            (
                "entitlement:com.apple.private.endpoint-security",
                "3 — native system extension",
                "Endpoint Security monitoring",
                False,
            ),
        ]
        for name, level, explanation, _granted in perms:
            granted = core.permission_snapshot().get(name, False)
            self._table.add_row(
                name, level, explanation, "yes" if granted else "no", key=name
            )

    def refresh_view(self) -> None:
        state = self.app.state
        core = state.core
        snapshot = core.permission_snapshot()
        granted_count = sum(1 for v in snapshot.values() if v)
        self._status.update(
            f"Retention: {self._retention.value or '(unset)'} days  |  "
            f"Threat-intel opt-in: {self._threat_intel.value}  |  "
            f"{granted_count}/{len(snapshot)} permissions recorded"
        )

    def cycle_sort(self) -> None:
        pass

    def open_selected(self) -> None:
        pass

    def apply_filters(self) -> None:
        self.refresh_view()

    def clear_filters(self) -> None:
        self.refresh_view()


__all__ = ["SettingsScreen"]
