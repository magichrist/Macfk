"""Findings list and detail screen (First.md §10.3–10.4, T-02-04).

Search / sort / filter findings by severity, confidence, module, first / last
seen, and status. Selecting a finding renders its full detail from the shared
contract fields: explanation, rule id, severity, confidence, evidence,
related items, recommended steps, and references.
"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import (
    Button,
    DataTable,
    Input,
    Select,
    Static,
)

from ..screens.base import BaseScreen
from ..widgets.common import EmptyState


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

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="findings-body"):
            yield Static("Findings", classes="section-title")
            yield Static(
                "Filter by severity, status, module, or keyword. Enter opens the detail view.",
                classes="hint",
            )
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

    # ------------------------------------------------------------------ public API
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
        # Reflect current filter state back into controls without re-triggering.
        self._search.value = state.search or ""
        try:
            self._severity.value = state.severity_filter or ""
            self._status.value = state.status_filter or ""
        except Exception:
            pass
        self._module.value = state.module_filter or ""

    def _selected_finding_id(self) -> str | None:
        try:
            row = self._table.ordered_rows[self._table.cursor_coordinate.row]
            return row.key.value
        except Exception:
            return None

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

    def open_selected(self) -> None:
        finding_id = self._selected_finding_id()
        if not finding_id:
            self.notify("No finding selected.", timeout=2)
            return
        state = self.app.state
        state.selected_finding_id = finding_id
        self.push_detail(FindingDetailScreen(finding_id))

    # ------------------------------------------------------------------ event handlers
    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id in ("findings-search", "findings-module"):
            self.apply_filters()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id in ("findings-severity", "findings-status"):
            self.apply_filters()


class FindingDetailScreen(BaseScreen):
    """Full detail for a single finding, pushed on top of the findings list."""

    view_name = "finding-detail"

    def __init__(self, finding_id: str) -> None:
        super().__init__()
        self._finding_id = finding_id
        self._body = Static(id="finding-detail-body")

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="finding-detail-body-scroll"):
            yield Static("Finding Detail", classes="section-title")
            yield self._body
            yield Button("Back", id="detail-back", variant="default")

    def on_mount(self) -> None:
        self.refresh_view()

    def refresh_view(self) -> None:
        state = self.app.state
        finding = state.core.get_finding(self._finding_id)
        if finding is None:
            self._body.update("Finding not found.")
            return
        sev = getattr(finding.severity, "value", str(finding.severity))
        conf = getattr(finding.confidence, "value", str(finding.confidence))
        lines = [
            f"ID: {finding.finding_id}",
            f"Rule: {finding.rule_id}",
            f"Module: {finding.module_id}",
            f"Severity: {sev}",
            f"Confidence: {conf}",
            f"Status: {finding.status}",
            f"First seen: {finding.first_seen}",
            f"Last seen: {finding.last_seen or '—'}",
            "",
            "Title:",
            f"  {finding.title}",
            "",
            "Description:",
            f"  {finding.description}",
            "",
            "Explanation:",
            f"  {finding.explanation or '—'}",
            "",
            "Recommended actions:",
        ]
        for action in finding.recommended_actions or []:
            lines.append(f"  - {action}")
        if not finding.recommended_actions:
            lines.append("  —")
        lines += [
            "",
            "References:",
        ]
        for ref in finding.references or []:
            lines.append(f"  - {ref}")
        if not finding.references:
            lines.append("  —")
        lines += [
            "",
            "Evidence references:",
        ]
        for ref in finding.evidence_references or []:
            lines.append(f"  - {ref}")
        if not finding.evidence_references:
            lines.append("  —")
        lines += [
            "",
            "Related observations:",
        ]
        for obs in finding.related_observations or []:
            lines.append(f"  - {obs}")
        if not finding.related_observations:
            lines.append("  —")
        lines += [
            "",
            "Related findings:",
        ]
        try:
            related = state.core.related_findings(self._finding_id)  # type: ignore[attr-defined]
            for rel in related:
                lines.append(f"  - {rel.finding_id} ({rel.rule_id})")
        except Exception:
            lines.append("  —")
        if not finding.related_observations:
            lines.append("  —")
        self._body.update("\n".join(lines))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "detail-back":
            try:
                self.app.pop_screen()
            except Exception:
                pass


__all__ = ["FindingDetailScreen", "FindingsScreen"]
