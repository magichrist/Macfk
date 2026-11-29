"""Overview area — host posture dashboard.

Renders from the shared core APIs: system info, security posture from
high-priority findings, module health and modules requiring permissions.
"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import DataTable, Static

from ..widgets.common import EmptyState
from .base import BaseScreen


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
            "No assessment data available yet. Run a module from the Tools area."
        )

    def content(self) -> ComposeResult:
        with VerticalScroll(id="overview-body"):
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

    def primary_focus_target(self):
        return self._findings_table if self._findings_table.display else self._modules_table

    def table(self):
        return self._findings_table if self._findings_table.display else self._modules_table

    def search_input(self):
        return None

    def refresh_view(self) -> None:
        state = self.app.state
        core = state.core

        info = core.system_info()
        macos = info.get("macos_version", "unknown")
        arch = info.get("hardware_architecture", "unknown")
        self._info.update(
            f"Host: macOS {macos} ({arch})   |   "
            f"Modules: {state.healthy_module_count()}/{state.total_module_count()} healthy   |   "
            f"Runs recorded: {len(state.runs_list())}"
        )

        high = state.high_priority_findings()
        posture = (
            "CRITICAL — high-priority findings require attention"
            if high
            else "No high-priority findings"
        )
        self._posture.update(
            f"Security posture: {posture}  ({len(high)} high-priority)"
        )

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

        has_data = bool(high) or bool(req) or state.runs_list()
        if not has_data:
            self.show_empty(
                self._empty,
                "No assessment data available yet. Run a module from the Tools area.",
            )
        else:
            self.hide_empty(self._empty)

        # Publish counts to the shell header/footer.
        self.app.query_one("HeaderBar").refresh_view()
        self.app.query_one("FooterBar").refresh_view()

    def open_selected(self) -> None:
        table = self.table()
        if table is None or table.row_count == 0:
            # Nothing to open; stay silent instead of surfacing a noisy toast
            # on every press of Enter.
            return
        try:
            row = table.ordered_rows[table.cursor_coordinate.row]
        except Exception:
            return
        key = row.key.value if row.key is not None else None
        state = self.app.state
        if table.id == "overview-findings" and key:
            state.set_investigation(
                entity_type="process",
                entity_id=key,
                entity_name=key,
            )
        elif table.id == "overview-modules" and key:
            state.set_investigation(
                entity_type="process",
                entity_id=key,
                entity_name=key,
            )
        self.app.query_one("DetailPanel").refresh_view()
        self.notify(f"Selected {key}", timeout=2)

    def apply_filters(self) -> None:
        self.refresh_view()

    def clear_filters(self) -> None:
        state = self.app.state
        state.clear_filters()
        self.refresh_view()

    def cycle_sort(self) -> None:
        self.refresh_view()


__all__ = ["OverviewScreen"]
