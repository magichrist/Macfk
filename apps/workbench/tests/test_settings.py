"""Tests for the Settings widget (local-only, opt-in threat intel, permissions).

Settings is no longer a top-level numbered area (reachable via the command
palette), but the widget remains functional and is exercised here by mounting it
into the shell's main region.
"""

from __future__ import annotations

from apps.workbench.screens.settings import SettingsScreen


async def _mount(app, pilot, widget):
    app.query_one("#main").mount(widget)
    await pilot.pause()
    return widget


def test_settings_renders_local_only_and_permission_explanations(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            app.show_area("overview")
            await pilot.pause()
            screen = SettingsScreen()
            await _mount(app, pilot, screen)
            # Permission table populated with 4 entries.
            table = screen._table
            assert len(table.rows) == 4
            cell_texts = [
                str(c)
                for index in range(table.row_count)
                for c in table.get_row_at(index)
            ]
            assert any("root" in t for t in cell_texts)
            assert any("full_disk_access" in t for t in cell_texts)
            # Opt-in toggle present and OFF by default (nothing silently enabled).
            assert screen._threat_intel.value is False
            # Local-first hint present.
            hint = str(screen.query_one(".hint").render())
            assert "local-first" in hint.lower()
            screen.remove()

    import asyncio

    asyncio.run(run())


def test_threat_intel_opt_in_off_by_default(app, fake_core):
    """External threat intelligence must be opt-in; never silently enabled."""
    screen = SettingsScreen()
    assert screen._threat_intel.value is False

    async def run():
        async with app.run_test() as pilot:
            app.show_area("overview")
            await pilot.pause()
            screen = SettingsScreen()
            await _mount(app, pilot, screen)
            assert screen._threat_intel.value is False
            screen.remove()

    import asyncio

    asyncio.run(run())


def test_retention_config_view(app, state, fake_core):
    async def run():
        async with app.run_test() as pilot:
            app.show_area("overview")
            await pilot.pause()
            screen = SettingsScreen()
            await _mount(app, pilot, screen)
            screen._retention.value = "90"
            screen.refresh_view()
            await pilot.pause()
            status_text = str(screen._status.render())
            assert "90" in status_text
            screen.remove()

    import asyncio

    asyncio.run(run())


__all__ = [
    "test_retention_config_view",
    "test_settings_renders_local_only_and_permission_explanations",
    "test_threat_intel_opt_in_off_by_default",
]
