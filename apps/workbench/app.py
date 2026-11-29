"""MacSOC workbench Textual application — persistent shell redesign.

The app owns the widget tree, global keybindings, shell layout and all styling.
Per the TUI-Maker contract, **all CSS lives in ``MacSOCApp.CSS``**.

The shell is persistent: header, left-rail workspace navigation, main content
region, contextual detail panel and footer are composed once. Switching between
the six areas (Overview, Investigations, Findings, Timeline, Evidence, Tools)
swaps the area widget inside the main region — no ``push_screen`` / pop per
area, so focus, scroll position and the investigation context survive area
changes.

All screens read state through ``self.app.state`` and write the investigation
context via ``self.app.state.investigation``.
"""

from __future__ import annotations

from textual.app import App, ComposeResult
from textual.coordinate import Coordinate
from textual.containers import Horizontal, VerticalScroll
from textual.widget import Widget
from textual.widgets import DataTable, Static

# DataTable binds Enter to "select_cursor" (cell selection) which shadows the
# workbench's "Enter -> open detail" app binding. Override it so Enter always
# opens the selected item's detail on every workbench table.
_orig_select_cursor = DataTable.action_select_cursor


def _workbench_select_cursor(self) -> None:  # type: ignore[no-redef]
    _orig_select_cursor(self)
    self.app.action_open_selected()


DataTable.action_select_cursor = _workbench_select_cursor

from .design import (
    AMBER,
    DARK_PANEL_BG,
    DEEP_PANEL_BG,
    GUMMY_LIGHT_PINK,
    GUMMY_PINK,
    GUMMY_RED,
    HOVER_BG,
    PHOSPHOR,
    SELECTED_BG,
    TEXT_MUTED,
    TEXT_PRIMARY,
    YELLOW,
)
from .keybindings import GLOBAL_BINDINGS, GOTO_TARGETS
from .screens.evidence import EvidenceScreen
from .screens.findings import FindingsScreen
from .screens.investigations import InvestigationsScreen
from .screens.overview import OverviewScreen
from .screens.timeline import TimelineScreen
from .screens.tools import ToolsScreen
from .state.app_state import AppState
from .widgets.common import FooterBar, HeaderBar
from .widgets.left_rail import AREAS, DetailPanel, LeftRail


class MacSOCApp(App):
    """Keyboard-driven security workbench application (persistent shell)."""

    # All styling in App.CSS (TUI-Maker rule §3) so palette constants interpolate.
    CSS = f"""
    Screen {{
        layout: vertical;
        background: {DEEP_PANEL_BG};
        color: {TEXT_PRIMARY};
    }}
    #shell-body {{
        layout: horizontal;
        height: 1fr;
    }}
    #left-rail {{
        width: 24;
        background: {DARK_PANEL_BG};
        border-right: solid {GUMMY_PINK};
    }}
    #main {{
        width: 1fr;
        height: 1fr;
        padding: 1 1;
        background: {DEEP_PANEL_BG};
    }}
    #detail-panel {{
        width: 34;
        background: {DARK_PANEL_BG};
        border-left: solid {GUMMY_PINK};
        padding: 1 2;
    }}
    #app-footer {{
        height: 3;
        background: {DARK_PANEL_BG};
        color: {TEXT_MUTED};
        border-top: solid {GUMMY_PINK};
        content-align: left middle;
        padding: 0 1;
    }}
    DataTable {{
        background: {DEEP_PANEL_BG};
        color: {TEXT_PRIMARY};
        border: solid {GUMMY_PINK};
        scrollbar-background: {DARK_PANEL_BG};
        scrollbar-color: {AMBER};
    }}
    DataTable:focus {{
        border: tall {AMBER};
    }}
    DataTable > .datatable--cursor {{
        background: {SELECTED_BG};
        color: {YELLOW};
    }}
    DataTable > .datatable--hover {{
        background: {HOVER_BG};
        color: {YELLOW};
    }}
    VerticalScroll {{ background: {DEEP_PANEL_BG}; }}
    Input, Select, Button {{
        background: {DARK_PANEL_BG};
        color: {TEXT_PRIMARY};
        border: solid {GUMMY_PINK};
    }}
    Input:focus, Select:focus, Button:focus {{ border: tall {AMBER}; }}
    Button:hover {{ background: {GUMMY_PINK}; color: {DEEP_PANEL_BG}; }}
    .focused {{ border: tall {AMBER}; background: {DARK_PANEL_BG}; }}
    Button:focus,
    Input:focus,
    DataTable:focus,
    Select:focus,
    Checkbox:focus {{
        border: tall {AMBER};
        background: {DARK_PANEL_BG};
    }}
    .section-title {{
        color: {PHOSPHOR};
        text-style: bold;
        padding: 0 0 1 0;
    }}
    .hint {{ color: {GUMMY_LIGHT_PINK}; }}
    #empty-state {{
        color: {TEXT_MUTED};
        text-style: italic;
        padding: 1 2;
    }}
    .severity-badge {{
        padding: 0 1;
        text-style: bold;
        color: {TEXT_PRIMARY};
        border: round {GUMMY_PINK};
    }}
    .severity-badge.critical {{ background: {GUMMY_RED}; color: {DEEP_PANEL_BG}; }}
    .severity-badge.high {{ background: {GUMMY_RED}; color: {TEXT_PRIMARY}; }}
    .severity-badge.medium {{ background: {AMBER}; color: {DEEP_PANEL_BG}; }}
    .severity-badge.low {{ background: {SELECTED_BG}; color: {YELLOW}; }}
    .severity-badge.info {{ background: {DARK_PANEL_BG}; color: {PHOSPHOR}; }}
    """

    def get_css_variables(self) -> dict[str, str]:
        """Override Textual's blue theme with the MacSOC palette (no blue)."""
        variables = super().get_css_variables()
        variables.update(
            {
                "primary": AMBER,
                "secondary": "#ff5fa2",
                "accent": AMBER,
                "warning": YELLOW,
                "error": GUMMY_RED,
                "success": PHOSPHOR,
                "background": DEEP_PANEL_BG,
                "surface": DARK_PANEL_BG,
                "panel": DARK_PANEL_BG,
                "border": AMBER,
                "selected": SELECTED_BG,
                "border-blurred": "#4a3a20",
                "block-cursor-background": SELECTED_BG,
                "block-cursor-foreground": YELLOW,
                "block-cursor-text-style": "bold",
                "scrollbar": "#6b4a17",
                "scrollbar-active": AMBER,
                "input-cursor-background": YELLOW,
                "input-cursor-foreground": DEEP_PANEL_BG,
                "text-accent": YELLOW,
                "text-primary": TEXT_PRIMARY,
                "text-secondary": TEXT_MUTED,
                "text-muted": TEXT_MUTED,
            }
        )
        return variables

    # Named areas mounted into the persistent shell's main region.
    SCREENS = {
        "overview": OverviewScreen,
        "investigations": InvestigationsScreen,
        "findings": FindingsScreen,
        "timeline": TimelineScreen,
        "evidence": EvidenceScreen,
        "tools": ToolsScreen,
    }

    BINDINGS = list(GLOBAL_BINDINGS)

    def __init__(self, state: AppState) -> None:
        super().__init__()
        self.state = state
        self._goto_pending: bool = False

    # ------------------------------------------------------------------ lifecycle
    def compose(self) -> ComposeResult:
        yield HeaderBar(self.state, id="app-header")
        with Horizontal(id="shell-body"):
            yield LeftRail(self.state, id="left-rail")
            yield VerticalScroll(id="main")
            yield DetailPanel(self.state, id="detail-panel")
        yield FooterBar(self.state, id="app-footer")

    def on_mount(self) -> None:
        self.state.current_view = "overview"
        self.show_area("overview")
        self.title = "MacSOC Workbench"

    # ------------------------------------------------------------------ g-prefix goto + contextual list keys
    def on_key(self, event) -> None:  # type: ignore[override]
        key = event.key

        if self._goto_pending:
            self._goto_pending = False
            if key == "g":
                # ``gg`` -> top of the focused list.
                self._list_cursor_top()
                event.stop()
                return
            target = GOTO_TARGETS.get(key)
            if target is not None:
                getattr(self, "action_" + target[0])()
                event.stop()
                return
            # False start: ``g`` followed by an unrelated key. Let that key's
            # normal binding/action run.
            return

        if key == "g":
            self._goto_pending = True
            event.stop()
            return

        if key == "f":
            self._focus_search()
            event.stop()
            return
        if key == "s":
            self._current_area().cycle_sort()
            event.stop()
            return
        if key == "c":
            self._current_area().clear_filters()
            event.stop()
            return
        if key == "r":
            self._current_area().refresh_view()
            event.stop()
            return
        if key == "G":
            self._list_cursor_bottom()
            event.stop()
            return

    # ------------------------------------------------------------------ area switching
    def show_area(self, name: str) -> None:
        """Mount the named area widget into the main region (swap, not push)."""
        if name not in self.SCREENS:
            self.notify(f"Unknown area: {name}", timeout=2)
            return
        main = self.query_one("#main", VerticalScroll)
        for child in list(main.children):
            child.remove()
        cls = self.SCREENS[name]
        area = cls()
        main.mount(area)
        self.state.current_view = name
        self.query_one("#left-rail", LeftRail).set_active(name)
        self.query_one("#detail-panel", DetailPanel).refresh_view()
        self.query_one("#app-footer", FooterBar).refresh_view()
        self.query_one("#app-header", HeaderBar).refresh_view()
        # Give the newly shown area's primary table the focus so arrow / cursor
        # keys navigate it immediately (bindings route through the focused
        # widget's chain, so a stale focus would drive a removed table). Defer
        # with a timer so the focus is applied after Textual's post-mount focus
        # restoration has settled and won't be clobbered.
        self.set_timer(0.05, self._focus_area_primary)

    def _focus_area_primary(self) -> None:
        area = self._current_area()
        if area is None:
            return
        target = area.primary_focus_target()
        if target is not None and getattr(target, "can_focus", False):
            self.set_focus(target)
    def _current_area(self):
        try:
            main = self.query_one("#main", VerticalScroll)
        except Exception:
            return None
        children = list(main.children)
        return children[0] if children else None

    def _focus_search(self) -> None:
        area = self._current_area()
        if area is None:
            return
        search = area.search_input()
        if search is not None and getattr(search, "can_focus", False):
            self.set_focus(search)
        else:
            self.notify("No searchable field on this view.", timeout=2)

    def _list_cursor_top(self) -> None:
        self._move_cursor_to(0)

    def _list_cursor_bottom(self) -> None:
        area = self._current_area()
        if area is None:
            return
        table = area.table()
        if table is None or table.row_count == 0:
            return
        table.cursor_coordinate = Coordinate(table.row_count - 1, 0)

    def _move_cursor_to(self, row: int) -> None:
        area = self._current_area()
        if area is None:
            return
        table = area.table()
        if table is None or table.row_count == 0:
            return
        table.cursor_coordinate = Coordinate(max(0, min(row, table.row_count - 1)), 0)

    # ------------------------------------------------------------------ actions (global keybindings)
    def action_show_overview(self) -> None:
        self.show_area("overview")

    def action_show_investigations(self) -> None:
        self.show_area("investigations")

    def action_show_findings(self) -> None:
        self.show_area("findings")

    def action_show_timeline(self) -> None:
        self.show_area("timeline")

    def action_show_evidence(self) -> None:
        self.show_area("evidence")

    def action_show_tools(self) -> None:
        self.show_area("tools")

    def action_cursor_down(self) -> None:
        if self._focused_in_rail():
            self._rail_focus_target(1)
            return
        self._move_cursor_delta(1)

    def action_cursor_up(self) -> None:
        if self._focused_in_rail():
            self._rail_focus_target(-1)
            return
        self._move_cursor_delta(-1)

    def _focused_in_rail(self) -> bool:
        focused = self.focused
        if focused is None:
            return False
        try:
            rail = self.query_one("#left-rail", LeftRail)
        except Exception:
            return False
        if focused is rail:
            return True
        try:
            return focused in list(rail.query(".area-item"))
        except Exception:
            return False

    def _rail_focus_target(self, direction: int) -> None:
        try:
            rail = self.query_one("#left-rail", LeftRail)
        except Exception:
            return
        items = [w for w in rail.query(".area-item") if getattr(w, "can_focus", False)]
        if not items:
            return
        focused = self.focused
        try:
            current = items.index(focused) if focused in items else -1
        except ValueError:
            current = -1
        nxt = (current + direction) % len(items)
        target = items[nxt]
        if getattr(target, "can_focus", False):
            self.set_focus(target)

    def _move_cursor_delta(self, delta: int) -> None:
        area = self._current_area()
        if area is None:
            return
        table = area.table()
        if table is None or table.row_count == 0:
            return
        current = table.cursor_coordinate.row if table.cursor_coordinate else 0
        self._move_cursor_to(current + delta)

    def action_focus_panel_left(self) -> None:
        self._cycle_panel_focus(-1)

    def action_focus_panel_right(self) -> None:
        self._cycle_panel_focus(1)

    def _panel_for_widget(self, widget):
        """Return the shell panel widget that contains ``widget`` (or None)."""
        if widget is None:
            return None
        panels = self._panel_order()
        if widget in panels:
            return widget
        node = widget
        while node is not None:
            if node in panels:
                return node
            node = node.parent
        return None

    def _cycle_panel_focus(self, direction: int) -> None:
        panels = self._panel_order()
        focused = self.focused
        current_index = -1
        for index, panel in enumerate(panels):
            if self._panel_for_widget(focused) is panel:
                current_index = index
                break
        next_index = (current_index + direction) % len(panels)
        target = panels[next_index]
        if target.id == "main":
            area = self._current_area()
            inner = area.primary_focus_target() if area else None
            if inner is not None and getattr(inner, "can_focus", False):
                target = inner
        if getattr(target, "can_focus", False):
            self.set_focus(target)

    def _panel_order(self) -> list:
        return [
            self.query_one("#left-rail", LeftRail),
            self.query_one("#main", VerticalScroll),
            self.query_one("#detail-panel", DetailPanel),
        ]

    def action_open_selected(self) -> None:
        area = self._current_area()
        if area is not None:
            area.open_selected()

    def action_pop_overlay(self) -> None:
        """Esc: leave a search focus, or step back through the investigation."""
        focused = self.focused
        area = self._current_area()
        if area is not None:
            search = area.search_input()
            if search is not None and focused is search:
                table = area.primary_focus_target()
                if table is not None and getattr(table, "can_focus", False):
                    self.set_focus(table)
                    return
        if self.state.investigation.active:
            self.state.pop_entity()
            self.query_one("#detail-panel", DetailPanel).refresh_view()
            self.query_one("#app-footer", FooterBar).refresh_view()
        else:
            self.notify("Nothing to go back to. Press q to quit.", timeout=2)

    def action_focus_search(self) -> None:
        self._focus_search()

    def action_open_command_palette(self) -> None:
        self.notify("Command palette: wireframe — type a command and press Enter.", timeout=3)

    def action_show_help(self) -> None:
        self.notify(
            "Keys: j/k down/up, h/l panel, Enter open, Esc back, / search, "
            ": commands, ? help, Tab next, g o/i/f/t/e/T goto area, q back/quit.",
            timeout=5,
        )

    def action_focus_next(self) -> None:
        """Tab: cycle focus between rail, main table and detail panel."""
        panels = self._panel_order()
        focused = self.focused
        current_index = -1
        for index, panel in enumerate(panels):
            if self._panel_for_widget(focused) is panel:
                current_index = index
                break
        next_index = (current_index + 1) % len(panels)
        target = panels[next_index]
        if target.id == "main":
            area = self._current_area()
            inner = area.primary_focus_target() if area else None
            if inner is not None and getattr(inner, "can_focus", False):
                target = inner
        if getattr(target, "can_focus", False):
            self.set_focus(target)

    def action_focus_explorer(self) -> None:
        """Focus the active area's primary table (compat focus helper)."""
        self._focus_area_primary()

    def action_back_or_quit(self) -> None:
        """q: back through investigation context, otherwise quit."""
        if self.state.investigation.active:
            self.state.pop_entity()
            self.query_one("#detail-panel", DetailPanel).refresh_view()
            self.query_one("#app-footer", FooterBar).refresh_view()
        else:
            self.action_quit()

    def action_quit(self) -> None:
        if self.state.launch_busy:
            self.notify(
                "A module run is in progress. Press ctrl-q to force quit.",
                timeout=3,
            )
            return
        self.exit()

    def action_force_quit(self) -> None:
        self.exit()

    # ------------------------------------------------------------------ helpers used by areas
    def is_running(self, module_id: str) -> bool:
        return self.state.is_running(module_id)


__all__ = ["MacSOCApp"]
