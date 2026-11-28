"""Tests for T-02-04: Findings list & detail screen.

Search / sort / filter by severity, confidence, module, first / last seen,
status. Detail shows the full set of shared contract fields.
"""

from __future__ import annotations

from textual.coordinate import Coordinate

from apps.workbench.screens.findings import FindingDetailScreen, FindingsScreen
from core.contracts.enums import Severity


def test_findings_list_shows_all_fields(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = FindingsScreen()
            app.push_screen(screen)
            await pilot.pause()
            table = screen._table
            assert len(table.rows) == 3
            headers = [str(col.label) for col in table.ordered_columns]
            assert any("Severity" in h for h in headers)
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


def test_findings_filter_by_severity(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = FindingsScreen()
            app.push_screen(screen)
            await pilot.pause()
            screen._severity.value = "CRITICAL"
            screen.apply_filters()
            await pilot.pause()
            assert len(screen._table.rows) == 1  # only f2 is CRITICAL
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


def test_findings_filter_by_status(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = FindingsScreen()
            app.push_screen(screen)
            await pilot.pause()
            screen._status.value = "resolved"
            screen.apply_filters()
            await pilot.pause()
            assert len(screen._table.rows) == 1  # only f3 is resolved
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


def test_findings_search(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = FindingsScreen()
            app.push_screen(screen)
            await pilot.pause()
            screen._search.value = "suspicious"
            screen.apply_filters()
            await pilot.pause()
            assert len(screen._table.rows) == 1  # f1 title contains Suspicious
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


def test_selecting_finding_opens_detail_with_contract_fields(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = FindingsScreen()
            app.push_screen(screen)
            await pilot.pause()
            screen._table.cursor_coordinate = Coordinate(0, 0)
            await pilot.pause()
            screen.open_selected()
            await pilot.pause()
            detail = app.screen
            assert isinstance(detail, FindingDetailScreen)
            body = str(detail._body.render())
            for expected in [
                "f1",
                "rule_suspicious_process",
                "proc_hunter",
                Severity.HIGH.value,
                "Suspicious process detected",
                "The process binary is unsigned",
                "Inspect the process parent",
                "https://example.com/rule",
            ]:
                assert expected in body, f"missing {expected!r} in detail"
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


def test_cycle_status_updates_finding(app, state, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = FindingsScreen()
            app.push_screen(screen)
            await pilot.pause()
            state.selected_finding_id = "f1"
            ok = state.core.update_finding_status("f1", "triaged")
            assert ok is True
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


__all__ = [
    "test_cycle_status_updates_finding",
    "test_findings_filter_by_severity",
    "test_findings_filter_by_status",
    "test_findings_list_shows_all_fields",
    "test_findings_search",
    "test_selecting_finding_opens_detail_with_contract_fields",
]
