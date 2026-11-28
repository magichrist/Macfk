"""Synthetic (fake) subprocess runner for tests.

Never spawns a real process. Returns canned :class:`SubprocessResult` values, so
tests are deterministic and independent of the host environment. Mirrors the
signature of :func:`core.execution.subprocess_runner.run_command`.
"""

from __future__ import annotations

from typing import Any

from core.execution.subprocess_runner import SubprocessResult


class FakeSubprocessRunner:
    """Deterministic substitute for :func:`run_command`.

    Records every invocation and returns results from a configured queue,
    falling back to a default success result. No process is ever spawned and
    ``shell=True`` is never possible because commands are always argument lists.
    """

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.queue: list[SubprocessResult] = []
        self.default = SubprocessResult(
            command=["synthetic"],
            exit_code=0,
            stdout="synthetic output\n",
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.01,
        )

    async def run_command(
        self,
        command: list[str],
        *,
        timeout: float = 30.0,
        max_output: int = 1_048_576,
        capture_version: bool = False,
    ) -> SubprocessResult:
        """Record the call and return the next queued result (or the default)."""
        self.calls.append(
            {
                "command": list(command),
                "timeout": timeout,
                "max_output": max_output,
                "capture_version": capture_version,
            }
        )
        if self.queue:
            return self.queue.pop(0)
        return self.default
