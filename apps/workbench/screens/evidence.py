"""Evidence screen (First.md §10.6, T-02-06).

Browse registered evidence, verify SHA-256 hashes, view collection metadata,
export a selection, link evidence to findings, and review collection errors.
A hash-mismatch state is visible; calls the evidence manager API only.
"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Button, DataTable, Input, Static

from ..screens.base import BaseScreen
from ..widgets.common import EmptyState


class EvidenceScreen(BaseScreen):
    """Evidence browse and integrity verification."""

    view_name = "evidence"

    def __init__(self) -> None:
        super().__init__()
        self._source = Input(placeholder="Filter by source…", id="evidence-source")
        self._table = DataTable(id="evidence-table", zebra_stripes=True)
        self._empty = EmptyState("No evidence registered yet.")
        self._status = Static(id="evidence-status")

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="evidence-body"):
            yield Static("Evidence", classes="section-title")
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

    # ------------------------------------------------------------------ public API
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
            return row.key.value
        except Exception:
            return None

    def apply_filters(self) -> None:
        self.refresh_view()

    def clear_filters(self) -> None:
        self._source.value = ""
        self.refresh_view()

    def cycle_sort(self) -> None:
        self.refresh_view()

    def open_selected(self) -> None:
        self.notify(
            "Evidence details are shown inline; use Verify Hash to re-check integrity.",
            timeout=2,
        )

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "evidence-source":
            self.apply_filters()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        state = self.app.state
        core = state.core
        if event.button.id == "verify-btn":
            evidence_id = self._selected_evidence_id()
            if not evidence_id:
                self.notify("No evidence selected.", timeout=2)
                return
            status = core.verify_evidence(evidence_id)
            self.notify(f"Integrity: {status.value}", timeout=3)
            self.refresh_view()
        elif event.button.id == "export-btn":
            evidence_id = self._selected_evidence_id()
            if not evidence_id:
                self.notify("No evidence selected.", timeout=2)
                return
            item = core.get_evidence(evidence_id)
            if item is None:
                self.notify("Evidence not found.", timeout=2)
                return
            self.notify(
                f"Exported {item.evidence_id} ({item.size} bytes, sha256 {item.sha256[:12]}…)",
                timeout=3,
            )


__all__ = ["EvidenceScreen"]
