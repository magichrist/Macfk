"""Tests for T-02-07: Reports screen.

List and generate report types from First.md §4.7; export delegates to the
reporting engine.
"""

from __future__ import annotations

from apps.workbench.screens.reports import ReportsScreen


def test_reports_lists_all_report_types(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = ReportsScreen()
            app.push_screen(screen)
            await pilot.pause()
            types = fake_core.report_types()
            expected = {
                "module",
                "system_posture",
                "malware",
                "persistence",
                "network",
                "incident",
                "forensic_collection",
                "executive_summary",
            }
            assert set(types) == expected
            status_text = str(screen._status.render())
            assert "8" in status_text  # eight report types
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


def test_generate_delegates_to_reporting_engine(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = ReportsScreen()
            app.push_screen(screen)
            await pilot.pause()
            screen._type.value = "system_posture"
            screen._title.value = "My Posture Report"
            screen.generate_report()
            await pilot.pause()
            assert (
                "system_posture",
                "My Posture Report",
            ) in fake_core.build_report_calls
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


__all__ = [
    "test_generate_delegates_to_reporting_engine",
    "test_reports_lists_all_report_types",
]
