"""Interactive progress display for module runs.

The progress bar lives on stderr so machine-readable stdout stays untouched.
It is only enabled for human (TABLE) output and is suppressed by ``--quiet``
and all machine formats.

Modules do not emit intermediate progress events, so the bar is deliberately
*indeterminate*: a spinner, a pulsing bar and elapsed time show that work is
ongoing without inventing a misleading percentage. Rich refreshes the display
from a background thread, so it keeps animating while the synchronous
``asyncio.run`` call blocks the main thread.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)


@contextmanager
def module_progress(module_id: str, *, enabled: bool) -> Iterator[None]:
    """Show an animated, indeterminate progress bar for one module run.

    Args:
        module_id: module being run, shown in the bar description.
        enabled: when False this is a no-op (machine formats / quiet mode).
    """
    if not enabled:
        yield None
        return

    # stderr only: stdout must remain pure data (tables / JSON / -w files).
    console = Console(stderr=True)
    progress = Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=28),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
        refresh_per_second=12,
        disable=False,
    )
    with progress:
        # total=None -> indeterminate/pulsing bar; no fabricated percentage.
        progress.add_task(f"running {module_id}", total=None)
        yield None
