"""Overview screen (First.md §10.1, T-02-02).

Shows macOS version, hardware architecture, last assessment, security posture,
high-priority findings, monitoring status, module counts, and modules requiring
permissions. Renders from mocked core APIs in tests; shows honest partial /
no-data states when there is nothing to report.
"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import DataTable, Static

from ..screens.base import BaseScreen
from ..widgets.common import EmptyState


class OverviewScreen(BaseScreen):
    """High-level security posture dashboard."""

    view_name = "overview"

    def __init__(self) -> None:
        super().__init__()
        self._info = Static(id="overview-info")
        self._posture = Static(id="overview-posture")
        self._findings_table = DataTable(id="overview-findings", zebra_stripes=True)
        self._modules_table = DataTable(id="overview-modules", zebra_stripes=True)
        self._empty = EmptyState(
            "No assessment data available yet. Run a module from the Tools screen."
        )

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="overview-body"):
            yield Static("Overview", classes="section-title")
            yield self._info
            yield self._posture
            yield Static("High-Priority Findings", classes="section-title")
            yield self._findings_table
            yield Static("Modules Requiring Permissions", classes="section-title")
            yield self._modules_table
            yield self._empty

    def on_mount(self) -> None:
        self._findings_table.add_columns(
            "Severity", "Rule", "Module", "Title", "First Seen"
        )
        self._modules_table.add_columns(
            "Module", "Version", "Missing Permissions", "Issues"
        )
        self.refresh_view()

    # ------------------------------------------------------------------ public API
    def refresh_view(self) -> None:
        state = self.app.state
        core = state.core

        # System info.
        info = core.system_info()
        macos = info.get("macos_version", "unknown")
        arch = info.get("hardware_architecture", "unknown")
        self._info.update(
            f"Host: macOS {macos} ({arch})   |   "
            f"Modules: {state.healthy_module_count()}/{state.total_module_count()} healthy   |   "
            f"Runs recorded: {len(state.runs_list())}"
        )

        # Security posture from high-priority findings.
        high = state.high_priority_findings()
        posture = (
            "CRITICAL — high-priority findings require attention"
            if high
            else "No high-priority findings"
        )
        self._posture.update(
            f"Security posture: {posture}  ({len(high)} high-priority)"
        )

        # High-priority findings table.
        self._findings_table.clear()
        for finding in high[:10]:
            sev = getattr(finding.severity, "value", str(finding.severity))
            self._findings_table.add_row(
                sev,
                finding.rule_id,
                finding.module_id,
                finding.title,
                finding.first_seen,
                key=finding.finding_id,
            )
        self._findings_table.display = bool(high)

        # Modules requiring permissions.
        self._modules_table.clear()
        req = state.modules_requiring_permissions()
        for mod in req:
            self._modules_table.add_row(
                mod.name,
                mod.version,
                ", ".join(mod.permissions_missing),
                "; ".join(mod.launch_issues[:2]),
                key=mod.module_id,
            )
        self._modules_table.display = bool(req)

        # Honest empty state.
        has_data = bool(high) or bool(req) or state.runs_list()
        if not has_data:
            self.show_empty(
                self._empty,
                "No assessment data available yet. Run a module from the Tools screen.",
            )
        else:
            self.hide_empty(self._empty)

    def open_selected(self) -> None:
        table = (
            self._findings_table
            if self._findings_table.display
            else self._modules_table
        )
        table.coordinate_to_cell_key(table.cursor_coordinate) if table.display else None
        # Kept minimal: selection opens finding detail is handled by the findings screen.
        self.notify(
            "Use the Findings screen to inspect a finding in detail.", timeout=2
        )

    def apply_filters(self) -> None:
        self.refresh_view()

    def cycle_sort(self) -> None:
        self.refresh_view()


__all__ = ["OverviewScreen"]
