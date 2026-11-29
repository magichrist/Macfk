"""Tools area — searchable module catalog with launch and cancellation.

Launching a tool calls the shared module manager API only; the workbench
implements no collection logic. Module health and permission requirements are
shown explicitly.
"""

from __future__ import annotations

import asyncio

from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Button, DataTable, Input, Static

from ..widgets.common import EmptyState
from .base import BaseScreen


class ToolsScreen(BaseScreen):
    """Searchable module catalog with launch and cancellation."""

    view_name = "tools"

    def __init__(self) -> None:
        super().__init__()
        self._search = Input(
            placeholder="Filter modules by name or description…", id="tools-search"
        )
        self._table = DataTable(id="tools-table", zebra_stripes=True)
        self._empty = EmptyState("No modules discovered.")
        self._status = Static(id="tools-status")
        self._launch_btn: Button | None = None
        self._cancel_btn: Button | None = None

    def content(self) -> ComposeResult:
        with VerticalScroll(id="tools-body"):
            yield Static(
                "Search a module, then press Enter to launch. Esc returns to the list.",
                classes="hint",
            )
            self._launch_btn = Button("Launch", id="launch-btn", variant="primary")
            self._cancel_btn = Button("Cancel Run", id="cancel-btn", variant="error")
            yield Horizontal(
                self._search,
                self._launch_btn,
                self._cancel_btn,
                id="tools-toolbar",
            )
            yield self._table
            yield self._empty
            yield self._status

    def on_mount(self) -> None:
        self._table.add_columns(
            "Module",
            "Version",
            "Status",
            "Last Execution",
            "Required Permissions",
            "Output Summary",
        )
        self._search.can_focus = True
        self.refresh_view()
        self.app.call_after_refresh(self.app.action_focus_explorer)

    def primary_focus_target(self):
        return self._table

    def table(self):
        return self._table

    def search_input(self):
        return self._search

    def refresh_view(self) -> None:
        state = self.app.state
        self._table.clear()
        for mod in state.modules():
            self._table.add_row(
                mod.name,
                mod.version,
                "healthy" if mod.healthy else "unhealthy",
                mod.last_execution or "—",
                ", ".join(mod.permissions_missing) or "none",
                mod.output_summary,
                key=mod.module_id,
            )
        has_rows = len(self._table.rows) > 0
        self._table.display = has_rows
        self._empty.display = not has_rows
        running = [
            m for m in state.modules() if m.is_running or state.is_running(m.module_id)
        ]
        self._status.update(
            f"{len(state.modules())} module(s)  |  {len(running)} running  |  "
            f"{len(state.modules_requiring_permissions())} need permissions"
        )
        self._enable_buttons(state)

    def _enable_buttons(self, state) -> None:
        selected = self._selected_module_id()
        running = selected is not None and state.is_running(selected)
        can_launch = False
        if selected is not None:
            ok, _ = state.core.can_launch(selected)
            can_launch = ok and not running
        launch_disabled = not selected or not can_launch or running
        if self._launch_btn is not None:
            self._launch_btn.disabled = launch_disabled
        if self._cancel_btn is not None:
            self._cancel_btn.disabled = not selected or not running

    def _selected_module_id(self) -> str | None:
        try:
            row = self._table.ordered_rows[self._table.cursor_coordinate.row]
        except Exception:
            return None
        return row.key.value if row.key is not None else None

    def apply_filters(self) -> None:
        state = self.app.state
        needle = (self._search.value or "").strip().lower()
        self._table.clear()
        for mod in state.modules():
            haystack = f"{mod.name} {mod.description} {mod.module_id}".lower()
            if needle and needle not in haystack:
                continue
            self._table.add_row(
                mod.name,
                mod.version,
                "healthy" if mod.healthy else "unhealthy",
                mod.last_execution or "—",
                ", ".join(mod.permissions_missing) or "none",
                mod.output_summary,
                key=mod.module_id,
            )
        has_rows = len(self._table.rows) > 0
        self._table.display = has_rows
        self._empty.display = not has_rows

    def open_selected(self) -> None:
        self.launch_selected()

    def cycle_sort(self) -> None:
        self.refresh_view()

    def clear_filters(self) -> None:
        self._search.value = ""
        self.refresh_view()

    # ------------------------------------------------------------------ launch / cancel
    def launch_selected(self) -> None:
        module_id = self._selected_module_id()
        if not module_id:
            # Nothing to launch; stay silent instead of surfacing a noisy toast
            # on every press of Enter.
            return
        state = self.app.state
        ok, issues = state.core.can_launch(module_id)
        if not ok:
            self.notify("Cannot launch: " + "; ".join(issues), timeout=3)
            return
        state.set_progress(module_id, 0.0, "starting", done=False)
        state.set_launch_busy(True)
        self.refresh_view()
        self.app.run_worker(
            self._run_module(module_id), exclusive=True, group="module_run"
        )

    async def _run_module(self, module_id: str) -> None:
        state = self.app.state
        try:
            result = await state.core.run_module(
                module_id,
                context={"module_id": module_id, "module_version": "unknown"},
            )
            state.set_progress(module_id, 100.0, "completed", done=True)
            self.notify(
                f"Module {module_id} finished: {result.status.value}", timeout=3
            )
        except Exception as exc:
            state.set_progress(module_id, 0.0, f"error: {exc}", done=True)
            self.notify(f"Module {module_id} failed: {exc}", timeout=3)
        finally:
            state.set_launch_busy(False)
            self.refresh_view()
            try:
                self.app.query_one("#app-header").refresh_view()
            except Exception:
                pass
            try:
                self.app.query_one("#app-footer").refresh_view()
            except Exception:
                pass

    def cancel_selected(self) -> None:
        module_id = self._selected_module_id()
        if not module_id:
            return
        state = self.app.state
        if state.core.cancel_module(module_id):
            state.set_progress(module_id, 0.0, "cancelled", done=True)
            self.notify(f"Cancellation requested for {module_id}", timeout=2)
        else:
            self.notify(f"No running task for {module_id}", timeout=2)
        self.refresh_view()

    # ------------------------------------------------------------------ event handlers
    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "tools-search":
            self.apply_filters()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "launch-btn":
            self.launch_selected()
        elif event.button.id == "cancel-btn":
            self.cancel_selected()


__all__ = ["ToolsScreen"]
