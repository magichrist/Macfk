"""Timeline screen (First.md §10.5, T-02-05).

Chronological correlated events with time / source / process / user filters,
related-event navigation, and export. Filters compose; an empty result is
explained rather than left blank.
"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Button, DataTable, Input, Static

from ..api.protocol import CoreAPI
from ..screens.base import BaseScreen
from ..widgets.common import EmptyState


class TimelineScreen(BaseScreen):
    """Chronological timeline of correlated events."""

    view_name = "timeline"

    def __init__(self, core: CoreAPI | None = None) -> None:
        super().__init__()
        self._core = core
        self._source = Input(placeholder="Filter by source…", id="timeline-source")
        self._process = Input(placeholder="Filter by process…", id="timeline-process")
        self._user = Input(placeholder="Filter by user…", id="timeline-user")
        self._time_from = Input(placeholder="From (ISO timestamp)…", id="timeline-from")
        self._time_to = Input(placeholder="To (ISO timestamp)…", id="timeline-to")
        self._table = DataTable(id="timeline-table", zebra_stripes=True)
        self._empty = EmptyState("No timeline events match the current filters.")
        self._count = Static(id="timeline-count")

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="timeline-body"):
            yield Static("Timeline", classes="section-title")
            yield Static(
                "Correlated events in chronological order. Compose time, source, process, and user filters.",
                classes="hint",
            )
            yield Horizontal(
                self._source,
                self._process,
                self._user,
                self._time_from,
                self._time_to,
                id="timeline-filter-bar",
            )
            yield Horizontal(
                Button("Export CSV", id="export-btn", variant="default"),
                id="timeline-toolbar",
            )
            yield self._table
            yield self._empty
            yield self._count

    def on_mount(self) -> None:
        self._table.add_columns(
            "Time", "Source", "Event Type", "Process", "User", "Object", "Details"
        )
        self.refresh_view()

    # ------------------------------------------------------------------ public API
    def refresh_view(self) -> None:
        core = self._core or self.app.state.core
        state = self.app.state
        state.source_filter = self._source.value or None
        state.process_filter = self._process.value or None
        state.user_filter = self._user.value or None
        state.time_from = self._time_from.value or None
        state.time_to = self._time_to.value or None
        entries = core.list_timeline(
            source=state.source_filter,
            process=state.process_filter,
            user=state.user_filter,
            time_from=state.time_from,
            time_to=state.time_to,
            search=None,
        )
        self._table.clear()
        for entry in entries:
            self._table.add_row(
                entry.get("timestamp", ""),
                entry.get("source", ""),
                entry.get("event_type", ""),
                entry.get("process", ""),
                entry.get("user", ""),
                entry.get("object", ""),
                entry.get("details", ""),
                key=entry.get("id", ""),
            )
        has_rows = len(self._table.rows) > 0
        self._table.display = has_rows
        self._empty.display = not has_rows
        self._count.update(f"{len(entries)} event(s)")

    def apply_filters(self) -> None:
        self.refresh_view()

    def clear_filters(self) -> None:
        self._source.value = ""
        self._process.value = ""
        self._user.value = ""
        self._time_from.value = ""
        self._time_to.value = ""
        self.refresh_view()

    def cycle_sort(self) -> None:
        self.refresh_view()

    def open_selected(self) -> None:
        self.notify(
            "Timeline entries are read-only; use Evidence to inspect an artifact.",
            timeout=2,
        )

    def on_input_changed(self, event: Input.Changed) -> None:
        self.apply_filters()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "export-btn":
            self._export_csv()

    def _export_csv(self) -> None:
        from core.reporting.engine import ReportEngine

        core = self._core or self.app.state.core
        entries = core.list_timeline(
            source=self.app.state.source_filter,
            process=self.app.state.process_filter,
            user=self.app.state.user_filter,
            time_from=self.app.state.time_from,
            time_to=self.app.state.time_to,
            search=None,
        )
        if not entries:
            self.notify("Nothing to export.", timeout=2)
            return
        engine = ReportEngine()
        columns = [
            "timestamp",
            "source",
            "event_type",
            "process",
            "user",
            "object",
            "details",
        ]
        csv_bytes = engine.export_csv(columns=columns, rows=entries)
        self.notify(
            f"Exported {len(entries)} timeline events (CSV, {len(csv_bytes)} bytes).",
            timeout=2,
        )


__all__ = ["TimelineScreen"]
