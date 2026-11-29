"""Tests for the Reports widget (report types + export delegation).

Reports is no longer a top-level numbered area (reachable via the command
palette), but the widget remains functional and is exercised here by mounting it
into the shell's main region.
"""

from __future__ import annotations

from apps.workbench.screens.reports import ReportsScreen


async def _mount(app, pilot, widget):
    app.query_one("#main").mount(widget)
    await pilot.pause()
    return widget


def test_reports_lists_all_report_types(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            app.show_area("overview")
            await pilot.pause()
            screen = ReportsScreen()
            await _mount(app, pilot, screen)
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
            screen.remove()

    import asyncio

    asyncio.run(run())


def test_generate_delegates_to_reporting_engine(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            app.show_area("overview")
            await pilot.pause()
            screen = ReportsScreen()
            await _mount(app, pilot, screen)
            screen._type.value = "system_posture"
            screen._title.value = "My Posture Report"
            screen.generate_report()
            await pilot.pause()
            assert (
                "system_posture",
                "My Posture Report",
            ) in fake_core.build_report_calls
            screen.remove()

    import asyncio

    asyncio.run(run())


__all__ = [
    "test_generate_delegates_to_reporting_engine",
    "test_reports_lists_all_report_types",
]
