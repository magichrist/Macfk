"""Tests for T-02-09: Settings screen.

Local-only settings, permission explanations, retention config view, and
opt-in toggles clearly marked. No setting silently enables external uploads.
"""

from __future__ import annotations

from apps.workbench.screens.settings import SettingsScreen


def test_settings_renders_local_only_and_permission_explanations(app, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = SettingsScreen()
            app.push_screen(screen)
            await pilot.pause()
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
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


def test_threat_intel_opt_in_off_by_default(app, fake_core):
    """External threat intelligence must be opt-in; never silently enabled."""
    screen = SettingsScreen()
    assert screen._threat_intel.value is False

    async def run():
        async with app.run_test() as pilot:
            app.push_screen(screen)
            await pilot.pause()
            assert screen._threat_intel.value is False
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


def test_retention_config_view(app, state, fake_core):
    async def run():
        async with app.run_test() as pilot:
            screen = SettingsScreen()
            app.push_screen(screen)
            await pilot.pause()
            screen._retention.value = "90"
            screen.refresh_view()
            await pilot.pause()
            status_text = str(screen._status.render())
            assert "90" in status_text
            app.pop_screen()
            await pilot.pause()

    import asyncio

    asyncio.run(run())


__all__ = [
    "test_retention_config_view",
    "test_settings_renders_local_only_and_permission_explanations",
    "test_threat_intel_opt_in_off_by_default",
]
