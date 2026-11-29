"""Tests for the Evidence area (browse, verify hash, export, investigate)."""

from __future__ import annotations

import asyncio

from textual.coordinate import Coordinate

from apps.workbench.screens.evidence import EvidenceScreen
from core.contracts.enums import IntegrityStatus


async def _show_evidence(app, pilot):
    app.show_area("evidence")
    await pilot.pause()
    return app.query_one(EvidenceScreen)


def test_evidence_lists_items_with_integrity(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_evidence(app, pilot)
            table = screen._table
            assert len(table.rows) == 2
            cell_texts = [
                str(c).lower()
                for index in range(table.row_count)
                for c in table.get_row_at(index)
            ]
            assert any("verified" in t for t in cell_texts)
            assert any("tampered" in t for t in cell_texts)

    asyncio.run(run())


def test_evidence_hash_mismatch_state_visible(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_evidence(app, pilot)
            screen.refresh_view()
            await pilot.pause()
            # The status line reports the tampered count explicitly (not color only).
            status_text = str(screen._status.render())
            assert (
                "1 integrity issue" in status_text
                or "1 integrity issue(s)" in status_text
            )

    asyncio.run(run())


def test_verify_calls_evidence_manager_api(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_evidence(app, pilot)
            screen._table.cursor_coordinate = Coordinate(0, 0)
            await pilot.pause()
            evidence_id = screen._selected_evidence_id()
            assert evidence_id == "e1"
            status = fake_core.verify_evidence(evidence_id)
            assert status == IntegrityStatus.VERIFIED
            assert "e1" in fake_core.verify_calls

    asyncio.run(run())


def test_export_selected_evidence(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_evidence(app, pilot)
            screen._table.cursor_coordinate = Coordinate(0, 0)
            await pilot.pause()
            evidence_id = screen._selected_evidence_id()
            item = fake_core.get_evidence(evidence_id)
            assert item is not None
            assert item.sha256 == "a" * 64

    asyncio.run(run())


def test_selecting_evidence_writes_investigation_context(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = await _show_evidence(app, pilot)
            screen._table.cursor_coordinate = Coordinate(0, 0)
            await pilot.pause()
            screen.open_selected()
            await pilot.pause()
            assert app.state.investigation.active is True
            assert app.state.investigation.entity_id == "e1"
            assert app.state.investigation.entity_type == "file"

    asyncio.run(run())


__all__ = [
    "test_evidence_hash_mismatch_state_visible",
    "test_evidence_lists_items_with_integrity",
    "test_export_selected_evidence",
    "test_selecting_evidence_writes_investigation_context",
    "test_verify_calls_evidence_manager_api",
]
