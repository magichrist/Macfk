"""Investigations area — the investigation workspace (the heart of MacSOC).

Shows the active investigation context (selected entity + related entities) with
tabs for Overview / Tree / Files / Network / Persistence / Logs. Selecting an
entity elsewhere in the workbench updates this view, and selecting a related
entity here pushes it into the investigation context (breadcrumb preserved).
"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import DataTable, Static

from ..state.app_state import AppState
from ..widgets.common import EmptyState
from .base import BaseScreen

# The investigation tab labels (wireframe; full tabbed views are phased in).
TABS = ["Overview", "Tree", "Files", "Network", "Persistence", "Logs"]


class InvestigationsScreen(BaseScreen):
    """Investigation workspace driven by :attr:`AppState.investigation`."""

    view_name = "investigations"

    def __init__(self) -> None:
        super().__init__()
        self._context = Static(id="investigation-context")
        self._tabs = Static(id="investigation-tabs")
        self._empty = EmptyState(
            "No entity under investigation. Select a finding, module, "
            "timeline entry or evidence item to begin an investigation."
        )
        self._detail_table = DataTable(id="investigation-table", zebra_stripes=True)

    def content(self) -> ComposeResult:
        with VerticalScroll(id="investigations-body"):
            yield self._context
            yield self._tabs
            yield self._detail_table
            yield self._empty

    def on_mount(self) -> None:
        self._tabs.update("Tabs:  " + "   |   ".join(TABS))
        self._detail_table.add_columns("Type", "Id", "Name", "Detail")
        self.refresh_view()

    def primary_focus_target(self):
        return self._detail_table

    def table(self):
        return self._detail_table

    def search_input(self):
        return None

    def refresh_view(self) -> None:
        state = self.app.state
        inv = state.investigation
        if not inv.active:
            self._context.update(
                "Investigation context: inactive. "
                "Select an entity to begin (e.g. from Findings or Tools)."
            )
            self._context.display = True
            self._detail_table.display = False
            self._empty.display = True
            self._empty.show(
                "No entity under investigation. Select a finding, module, "
                "timeline entry or evidence item to begin."
            )
            return
        self._empty.hide()
        self._detail_table.display = True
        parts = [
            f"Entity: {inv.entity_type or '—'} | {inv.entity_id or '—'}",
            f"Name: {inv.entity_name or '—'}",
            f"Breadcrumb: {' > '.join(s.get('entity_id','?') for s in inv.breadcrumb) or '—'}",
        ]
        self._context.update("  |  ".join(parts))

        self._detail_table.clear()
        rows = [
            ("Files", "related", "", str(len(inv.related_files))),
            ("Network", "related", "", str(len(inv.related_network))),
            ("Persistence", "related", "", str(len(inv.related_persistence))),
            ("Users", "related", "", str(len(inv.related_users))),
            ("Events", "related", "", str(len(inv.related_events))),
            ("Findings", "related", "", str(len(inv.related_findings))),
            ("Evidence", "ref", "", str(len(inv.evidence_references))),
        ]
        for r in rows:
            self._detail_table.add_row(*r, key=r[0])

    def open_selected(self) -> None:
        table = self.table()
        if table.row_count == 0:
            # Nothing to open; stay silent instead of surfacing a noisy toast
            # on every press of Enter.
            return
        try:
            row = table.ordered_rows[table.cursor_coordinate.row]
        except Exception:
            return
        key = row.key.value if row.key is not None else None
        state = self.app.state
        state.notify(f"Drilling into {key} — related-entity loading is wireframe.", timeout=2)

    def apply_filters(self) -> None:
        self.refresh_view()

    def clear_filters(self) -> None:
        self.refresh_view()

    def cycle_sort(self) -> None:
        self.refresh_view()


__all__ = ["InvestigationsScreen", "TABS"]
