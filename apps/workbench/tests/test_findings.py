"""Tests for the Findings area (search / filter / investigate selection).

Findings are filtered from real (fake) data; selecting a finding writes the
investigation context instead of pushing a disconnected detail screen.
"""

from __future__ import annotations

import asyncio

from textual.coordinate import Coordinate

from apps.workbench.screens.findings import FindingsScreen
from core.contracts.enums import Severity


async def _show_findings(app, pilot):
    app.show_area("findings")
    await pilot.pause()
    return app.query_one(FindingsScreen)


def test_findings_list_shows_all_fields(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_findings(app, pilot)
            table = screen._table
            assert len(table.rows) == 3
            headers = [str(col.label) for col in table.ordered_columns]
            assert any("Severity" in h for h in headers)

    asyncio.run(run())


def test_findings_filter_by_severity(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_findings(app, pilot)
            screen._severity.value = "CRITICAL"
            screen.apply_filters()
            await pilot.pause()
            assert len(screen._table.rows) == 1  # only f2 is CRITICAL

    asyncio.run(run())


def test_findings_filter_by_status(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_findings(app, pilot)
            screen._status.value = "resolved"
            screen.apply_filters()
            await pilot.pause()
            assert len(screen._table.rows) == 1  # only f3 is resolved

    asyncio.run(run())


def test_findings_search(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_findings(app, pilot)
            screen._search.value = "suspicious"
            screen.apply_filters()
            await pilot.pause()
            assert len(screen._table.rows) == 1  # f1 title contains Suspicious

    asyncio.run(run())


def test_selecting_finding_writes_investigation_context(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_findings(app, pilot)
            screen._table.cursor_coordinate = Coordinate(0, 0)
            await pilot.pause()
            screen.open_selected()
            await pilot.pause()
            assert app.state.investigation.active is True
            assert app.state.investigation.entity_id == "f1"
            assert app.state.investigation.entity_type == "process"
            assert "e1" in app.state.investigation.evidence_references

    asyncio.run(run())


def test_cycle_status_updates_finding(app, state, fake_core):
    async def run():
        async with app.run_test() as pilot:
            await _show_findings(app, pilot)
            state.selected_finding_id = "f1"
            ok = state.core.update_finding_status("f1", "triaged")
            assert ok is True

    asyncio.run(run())


__all__ = [
    "test_cycle_status_updates_finding",
    "test_findings_filter_by_severity",
    "test_findings_filter_by_status",
    "test_findings_list_shows_all_fields",
    "test_findings_search",
    "test_selecting_finding_writes_investigation_context",
]
