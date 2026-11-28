"""MacSOC workbench entry point.

Usage:

    python -m apps.workbench

The workbench presents and coordinates MacSOC security modules through the
shared core APIs (agent-01). It implements no collection logic of its own.
"""

from __future__ import annotations

from apps.workbench.api import MacSOCCoreAPI
from apps.workbench.app import MacSOCApp
from apps.workbench.state.app_state import AppState


def main() -> None:
    state = AppState(core=MacSOCCoreAPI())
    app = MacSOCApp(state=state)
    app.run()


if __name__ == "__main__":
    main()
