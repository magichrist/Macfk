"""Tests for T-02-02: Overview screen.

Renders from mocked core APIs; shows partial/no-data states honestly.
"""

from __future__ import annotations

from apps.workbench.screens.overview import OverviewScreen
from apps.workbench.tests.fakes import _finding, _module_view
from core.contracts.enums import Severity


def _table_cell_texts(table) -> list[str]:
    """Extract visible text from every cell of a DataTable robustly."""
    texts = []
    for index in range(table.row_count):
        texts.extend(str(cell) for cell in table.get_row_at(index))
    return texts


def test_overview_renders_host_and_module_counts(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = OverviewScreen()
            app.push_screen(screen)
            await pilot.pause()

            text = str(screen._info.render())
            assert "macOS 14.5" in text
            assert "arm64" in text
            assert "2/3 healthy" in text

            posture = str(screen._posture.render())
            assert "high-priority" in posture.lower() or "No high-priority" in posture

            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


def test_overview_shows_high_priority_findings(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = OverviewScreen()
            app.push_screen(screen)
            await pilot.pause()
            table = screen._findings_table
            # fake_core has f1 (HIGH) and f2 (CRITICAL) => 2 high-priority
            assert len(table.rows) == 2
            cell_texts = _table_cell_texts(table)
            assert any("HIGH" in t or "CRITICAL" in t for t in cell_texts)
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


def test_overview_shows_modules_requiring_permissions(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = OverviewScreen()
            app.push_screen(screen)
            await pilot.pause()
            table = screen._modules_table
            # fake_core mod_b requires full_disk_access
            assert len(table.rows) == 1
            cell_texts = _table_cell_texts(table)
            assert any("full_disk_access" in t for t in cell_texts)
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


def test_overview_shows_honest_empty_state(app, state, fake_core):
    """No data -> empty state is shown, not a blank screen."""
    fake_core.findings = []
    fake_core.runs = []
    fake_core.modules = {
        "mod_a": _module_view("mod_a", healthy=True, permissions_missing=[], issues=[])
    }

    async def run():
        async with app.run_test() as pilot:
            screen = OverviewScreen()
            app.push_screen(screen)
            await pilot.pause()
            assert screen._empty.display is True
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


def test_high_priority_only_counts_high_and_critical(state, fake_core):
    """Security posture only elevates on HIGH/CRITICAL (not color-only)."""
    assert len(state.high_priority_findings()) == 2  # f1 HIGH, f2 CRITICAL
    fake_core.findings = [_finding("f4", severity=Severity.LOW)]
    assert len(state.high_priority_findings()) == 0


__all__ = [
    "test_high_priority_only_counts_high_and_critical",
    "test_overview_renders_host_and_module_counts",
    "test_overview_shows_high_priority_findings",
    "test_overview_shows_honest_empty_state",
    "test_overview_shows_modules_requiring_permissions",
]
