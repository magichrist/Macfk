"""Async execution engine for MacSOC modules.

Runs :class:`core.contracts.SecurityModule` instances with:

* per-call ``asyncio`` timeouts (from the manifest),
* cancellation support,
* a concurrency semaphore,
* progress reporting for long-running modules,
* failure isolation: a module that times out, raises, or returns a bad result
  becomes a :class:`ModuleResult` with status ``FAILED`` and the error recorded.
  It never crashes the engine or the workbench.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from core.contracts import ModuleResult
from core.contracts.enums import ModuleStatus


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class ProgressEvent:
    """Emitted by :class:`ExecutionEngine` during a module run."""

    module_id: str
    percent: float | None = None
    message: str = ""


def _failed_result(
    module_id: str, module_version: str, started_at: str, error: str
) -> ModuleResult:
    return ModuleResult(
        module_id=module_id,
        module_version=module_version,
        started_at=started_at,
        completed_at=_utc_now(),
        status=ModuleStatus.FAILED,
        errors=[error],
    )


class ExecutionEngine:
    """Execute modules safely with bounded time and concurrency."""

    def __init__(self, max_concurrency: int = 4, default_timeout: float = 300.0):
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be >= 1")
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._default_timeout = float(default_timeout)
        self._running: dict[str, asyncio.Task] = {}

    def is_running(self, module_id: str) -> bool:
        return module_id in self._running

    async def run_module(
        self,
        module: Any,
        context: dict[str, Any],
        options: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        on_progress: Callable[[ProgressEvent], Any] | None = None,
    ) -> ModuleResult:
        options = options or {}
        module_id = str(context.get("module_id", "unknown"))
        module_version = str(context.get("module_version", "unknown"))
        timeout = self._default_timeout if timeout is None else float(timeout)

        async def _run() -> ModuleResult:
            async with self._semaphore:
                started_at = _utc_now()
                try:
                    await self._emit(
                        on_progress,
                        ProgressEvent(
                            module_id=module_id, percent=0.0, message="starting"
                        ),
                    )
                    result = await asyncio.wait_for(
                        module.run(context, options), timeout=timeout
                    )
                    if not isinstance(result, ModuleResult):
                        raise TypeError(
                            f"{module_id}.run() did not return a ModuleResult "
                            f"(got {type(result).__name__})"
                        )
                    await self._emit(
                        on_progress,
                        ProgressEvent(
                            module_id=module_id, percent=100.0, message="completed"
                        ),
                    )
                    return result
                except TimeoutError:
                    return _failed_result(
                        module_id,
                        module_version,
                        started_at,
                        f"module exceeded timeout of {timeout}s",
                    )
                except asyncio.CancelledError:
                    return _failed_result(
                        module_id, module_version, started_at, "execution cancelled"
                    )
                except Exception as exc:
                    return _failed_result(
                        module_id,
                        module_version,
                        started_at,
                        f"module raised {type(exc).__name__}: {exc}",
                    )

        task = asyncio.create_task(_run())
        self._running[module_id] = task
        try:
            return await task
        finally:
            self._running.pop(module_id, None)

    async def cancel(self, module_id: str) -> bool:
        """Request cancellation of a running module run. Returns True if a task was found."""
        task = self._running.get(module_id)
        if task is None or task.done():
            return False
        task.cancel()
        return True

    @staticmethod
    async def _emit(
        on_progress: Callable[[ProgressEvent], Any] | None, event: ProgressEvent
    ) -> None:
        if on_progress is None:
            return
        outcome = on_progress(event)
        if asyncio.iscoroutine(outcome):
            await outcome
