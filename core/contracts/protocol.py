"""The :class:`SecurityModule` protocol every MacSOC module implements.

First.md §5.3:

    class SecurityModule(Protocol):
        def describe(self) -> dict: ...
        async def run(self, context, options) -> "ModuleResult": ...
"""

from typing import Any, Protocol, runtime_checkable

from .models import ModuleResult


@runtime_checkable
class SecurityModule(Protocol):
    def describe(self) -> dict[str, Any]:
        """Return static module metadata."""

    async def run(
        self, context: dict[str, Any], options: dict[str, Any]
    ) -> ModuleResult:
        """Execute the module and return a schema-valid ModuleResult."""
