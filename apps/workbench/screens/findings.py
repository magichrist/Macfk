"""Findings area — the analyst alert queue.

Searchable, filterable findings list (severity, status, module, keyword).
Selecting a finding sets it as the investigation subject and populates the
context with its evidence references.
"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import DataTable, Input, Select, Static

from ..widgets.common import EmptyState
from .base import BaseScreen


class FindingsScreen(BaseScreen):
    """Searchable, filterable findings list."""

    view_name = "findings"

    SEVERITY_OPTIONS = [
        ("All", ""),
        ("CRITICAL", "CRITICAL"),
        ("HIGH", "HIGH"),
        ("MEDIUM", "MEDIUM"),
        ("LOW", "LOW"),
        ("INFO", "INFO"),
    ]
    STATUS_OPTIONS = [
        ("All", ""),
        ("new", "new"),
        ("triaged", "triaged"),
        ("suppressed", "suppressed"),
        ("resolved", "resolved"),
        ("false_positive", "false_positive"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._search = Input(
            placeholder="Search title, rule, module…", id="findings-search"
        )
        self._severity = Select(self.SEVERITY_OPTIONS, value="", id="findings-severity")
        self._status = Select(self.STATUS_OPTIONS, value="", id="findings-status")
        self._module = Input(placeholder="Filter by module id…", id="findings-module")
        self._table = DataTable(id="findings-table", zebra_stripes=True)
        self._empty = EmptyState("No findings match the current filters.")
        self._count = Static(id="findings-count")

    def content(self) -> ComposeResult:
        with VerticalScroll(id="findings-body"):
            yield Static("Filter by severity, status, module, or keyword. Enter opens the detail view.", classes="hint")
            yield Horizontal(
                self._search,
                self._severity,
                self._status,
                self._module,
                id="findings-filter-bar",
            )
            yield self._table
            yield self._empty
            yield self._count

    def on_mount(self) -> None:
        self._table.add_columns(
            "Severity", "Confidence", "Status", "Module", "Rule", "Title", "First Seen"
        )
        self.refresh_view()

    def primary_focus_target(self):
        return self._table

    def table(self):
        return self._table

    def search_input(self):
        return self._search

    def refresh_view(self) -> None:
        state = self.app.state
        findings = state.findings()
        self._table.clear()
        for finding in findings:
            sev = getattr(finding.severity, "value", str(finding.severity))
            conf = getattr(finding.confidence, "value", str(finding.confidence))
            self._table.add_row(
                sev,
                conf,
                finding.status,
                finding.module_id,
                finding.rule_id,
                finding.title,
                finding.first_seen,
                key=finding.finding_id,
            )
        has_rows = len(self._table.rows) > 0
        self._table.display = has_rows
        self._empty.display = not has_rows
        self._count.update(f"{len(findings)} finding(s)")
        self._sync_filters(state)

    def _sync_filters(self, state) -> None:
        self._search.value = state.search or ""
        try:
            self._severity.value = state.severity_filter or ""
            self._status.value = state.status_filter or ""
        except Exception:
            pass
        self._module.value = state.module_filter or ""

    def _selected_finding(self):
        try:
            row = self._table.ordered_rows[self._table.cursor_coordinate.row]
        except Exception:
            return None
        return row

    def open_selected(self) -> None:
        row = self._selected_finding()
        if row is None:
            # Nothing to open; stay silent instead of surfacing a noisy toast
            # on every press of Enter.
            return
        finding_id = row.key.value if row.key is not None else None
        state = self.app.state
        finding = state.core.get_finding(finding_id) if finding_id else None
        if finding is None:
            self.notify("Finding not found.", timeout=2)
            return
        state.selected_finding_id = finding_id
        state.set_investigation(
            entity_type="process",
            entity_id=finding_id,
            entity_name=finding.title,
            entity_data={
                "rule_id": finding.rule_id,
                "module_id": finding.module_id,
                "severity": getattr(finding.severity, "value", str(finding.severity)),
                "status": finding.status,
                "description": finding.description,
            },
            breadcrumb=[
                {
                    "entity_type": "finding",
                    "entity_id": finding_id,
                    "entity_name": finding.title,
                }
            ],
        )
        state.investigation.evidence_references = list(finding.evidence_references or [])
        state.investigation.related_findings = list(finding.related_observations or [])
        self.app.query_one("DetailPanel").refresh_view()
        self.notify(f"Investigating {finding_id}", timeout=2)

    def apply_filters(self) -> None:
        state = self.app.state
        state.search = self._search.value or ""
        state.severity_filter = self._severity.value or None
        state.status_filter = self._status.value or None
        state.module_filter = self._module.value or None
        self.refresh_view()

    def clear_filters(self) -> None:
        state = self.app.state
        state.clear_filters()
        self._search.value = ""
        self._severity.value = ""
        self._status.value = ""
        self._module.value = ""
        self.refresh_view()

    def cycle_sort(self) -> None:
        state = self.app.state
        order = ["", "severity", "module", "first_seen", "title"]
        idx = order.index(state.sort_field) if state.sort_field in order else -1
        state.sort_field = order[(idx + 1) % len(order)]
        state.sort_reverse = (
            not state.sort_reverse if state.sort_field == order[idx] else False
        )
        self.refresh_view()

    # ------------------------------------------------------------------ event handlers
    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id in ("findings-search", "findings-module"):
            self.apply_filters()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id in ("findings-severity", "findings-status"):
            self.apply_filters()


__all__ = ["FindingsScreen"]
