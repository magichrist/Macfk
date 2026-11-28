"""Reports screen (First.md §4.7, T-02-07).

List and generate report types, then export via the reporting engine. Export
requests delegate to the reporting engine API; the workbench assembles the
payload from collected runs, findings, and evidence.
"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Button, Input, Select, Static

from ..screens.base import BaseScreen


class ReportsScreen(BaseScreen):
    """Report generation and export."""

    view_name = "reports"

    REPORT_TYPE_OPTIONS = [
        ("Module report", "module"),
        ("System posture report", "system_posture"),
        ("Malware report", "malware"),
        ("Persistence report", "persistence"),
        ("Network report", "network"),
        ("Incident report", "incident"),
        ("Forensic collection report", "forensic_collection"),
        ("Executive summary", "executive_summary"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._type = Select(self.REPORT_TYPE_OPTIONS, value="module", id="reports-type")
        self._title = Input(placeholder="Report title", id="reports-title")
        self._status = Static(id="reports-status")

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="reports-body"):
            yield Static("Reports", classes="section-title")
            yield Static(
                "Generate a report from collected runs, findings, and evidence. "
                "Export delegates to the reporting engine.",
                classes="hint",
            )
            yield self._type
            yield self._title
            yield Button("Generate / Export", id="export-btn", variant="primary")
            yield self._status

    def on_mount(self) -> None:
        self.refresh_view()

    def refresh_view(self) -> None:
        self._status.update(
            f"Available report types: {len(self.REPORT_TYPE_OPTIONS)}  |  "
            f"Export formats: JSON, JSONL, Markdown, HTML, CSV, ZIP"
        )

    def cycle_sort(self) -> None:
        pass

    def open_selected(self) -> None:
        self.generate_report()

    def apply_filters(self) -> None:
        self.refresh_view()

    def clear_filters(self) -> None:
        self.refresh_view()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "export-btn":
            self.generate_report()

    def generate_report(self) -> None:
        state = self.app.state
        report_type = self._type.value or "module"
        title = self._title.value or f"MacSOC {report_type} report"
        state.set_launch_busy(True)
        self._status.update("Generating report…")
        self.app.run_worker(
            self._build(report_type, title), exclusive=True, group="report"
        )

    async def _build(self, report_type: str, title: str) -> None:
        state = self.app.state
        try:
            payload = await state.core.build_report(report_type, title)
            state.set_launch_busy(False)
            self._status.update(
                f"Report '{title}' generated ({len(payload)} bytes) — export delegated to reporting engine."
            )
            self.notify(f"Report generated: {len(payload)} bytes", timeout=3)
        except Exception as exc:
            state.set_launch_busy(False)
            self._status.update(f"Report generation failed: {exc}")
            self.notify(f"Report failed: {exc}", timeout=3)


__all__ = ["ReportsScreen"]
