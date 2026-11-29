"""Evidence area — browse registered evidence and verify SHA-256 integrity."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Button, DataTable, Input, Static

from ..widgets.common import EmptyState
from .base import BaseScreen


class EvidenceScreen(BaseScreen):
    """Evidence browse and integrity verification."""

    view_name = "evidence"

    def __init__(self) -> None:
        super().__init__()
        self._source = Input(placeholder="Filter by source…", id="evidence-source")
        self._table = DataTable(id="evidence-table", zebra_stripes=True)
        self._empty = EmptyState("No evidence registered yet.")
        self._status = Static(id="evidence-status")

    def content(self) -> ComposeResult:
        with VerticalScroll(id="evidence-body"):
            yield Static(
                "Browse collected artifacts, verify SHA-256 integrity, and export. "
                "Tampered or missing hashes are shown explicitly.",
                classes="hint",
            )
            yield Horizontal(self._source, id="evidence-filter-bar")
            yield Horizontal(
                Button("Verify Hash", id="verify-btn", variant="primary"),
                Button("Export Selected", id="export-btn", variant="default"),
                id="evidence-toolbar",
            )
            yield self._table
            yield self._empty
            yield self._status

    def on_mount(self) -> None:
        self._table.add_columns(
            "Source", "Integrity", "Size", "Collected At", "Original Path", "SHA-256"
        )
        self.refresh_view()

    def primary_focus_target(self):
        return self._table

    def table(self):
        return self._table

    def search_input(self):
        return self._source

    def refresh_view(self) -> None:
        state = self.app.state
        core = state.core
        state.source_filter = self._source.value or None
        evidence = core.list_evidence(source=state.source_filter)
        self._table.clear()
        for item in evidence:
            status = getattr(item.integrity_status, "value", str(item.integrity_status))
            self._table.add_row(
                item.source,
                status,
                str(item.size),
                item.collected_at,
                item.original_path,
                item.sha256,
                key=item.evidence_id,
            )
        has_rows = len(self._table.rows) > 0
        self._table.display = has_rows
        self._empty.display = not has_rows
        tampered = sum(
            1
            for item in evidence
            if getattr(item.integrity_status, "value", str(item.integrity_status))
            in ("tampered", "missing")
        )
        self._status.update(
            f"{len(evidence)} item(s)  |  {tampered} integrity issue(s)"
        )

    def _selected_evidence_id(self) -> str | None:
        try:
            row = self._table.ordered_rows[self._table.cursor_coordinate.row]
        except Exception:
            return None
        return row.key.value if row.key is not None else None

    def open_selected(self) -> None:
        evidence_id = self._selected_evidence_id()
        if not evidence_id:
            # Nothing to open; stay silent instead of surfacing a noisy toast
            # on every press of Enter.
            return
        state = self.app.state
        core = state.core
        item = core.get_evidence(evidence_id)
        if item is None:
            self.notify("Evidence not found.", timeout=2)
            return
        state.selected_evidence_id = evidence_id
        state.set_investigation(
            entity_type="file",
            entity_id=evidence_id,
            entity_name=item.original_path,
            entity_data={
                "source": item.source,
                "integrity": getattr(item.integrity_status, "value", str(item.integrity_status)),
                "size": item.size,
                "collected_at": item.collected_at,
                "sha256": item.sha256,
            },
            breadcrumb=[{"entity_type": "evidence", "entity_id": evidence_id}],
        )
        state.investigation.evidence_references = [evidence_id]
        self.app.query_one("DetailPanel").refresh_view()
        self.notify(f"Investigating evidence {evidence_id}", timeout=2)

    def apply_filters(self) -> None:
        self.refresh_view()

    def clear_filters(self) -> None:
        self._source.value = ""
        self.refresh_view()

    def cycle_sort(self) -> None:
        self.refresh_view()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "evidence-source":
            self.apply_filters()


__all__ = ["EvidenceScreen"]
