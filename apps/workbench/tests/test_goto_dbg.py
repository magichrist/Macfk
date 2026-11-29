"""Debug: step-level goto tracing."""

from __future__ import annotations

import asyncio

from apps.workbench.app import MacSOCApp
from apps.workbench.state.app_state import AppState
from apps.workbench.tests.fakes import FakeCoreAPI
from apps.workbench.keybindings import GOTO_TARGETS


def test_step_goto():
    async def run():
        app = MacSOCApp(state=AppState(core=FakeCoreAPI()))
        async with app.run_test() as pilot:
            await pilot.pause()
            with open("/tmp/stepgoto.txt", "w") as f:
                f.write("started\n")
            items = list(GOTO_TARGETS.items())
            for key, (action, label) in items[:2]:
                with open("/tmp/stepgoto.txt", "a") as f:
                    f.write(f"BEFORE press g ({key})\n")
                await pilot.press("g")
                with open("/tmp/stepgoto.txt", "a") as f:
                    f.write(f"AFTER press g ({key}) pending={app._goto_pending}\n")
                await pilot.press(key)
                with open("/tmp/stepgoto.txt", "a") as f:
                    f.write(f"AFTER press {key} view={app.state.current_view}\n")
                await pilot.pause()
                with open("/tmp/stepgoto.txt", "a") as f:
                    f.write(f"AFTER pause ({key}) view={app.state.current_view}\n")

    asyncio.run(run())
