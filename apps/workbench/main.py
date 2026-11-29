"""MacSOC workbench entry point.

Usage::

    python -m apps.workbench          # legacy direct entry
    macfk tui                         # unified CLI entry (preferred)

The workbench presents and coordinates MacSOC security modules through the
shared core APIs (agent-01). It implements no collection logic of its own.
"""

from __future__ import annotations

from apps.workbench.api import MacSOCCoreAPI
from apps.workbench.app import MacSOCApp
from apps.workbench.state.app_state import AppState


def build_state(
    *, modules_dir: str = "modules", db_path: str = "macsoc.db"
) -> AppState:
    """Build the workbench state from shared core APIs (shared by both entries)."""
    return AppState(core=MacSOCCoreAPI(modules_dir=modules_dir, db_path=db_path))


def main() -> None:
    MacSOCApp(state=build_state()).run()


if __name__ == "__main__":
    main()
