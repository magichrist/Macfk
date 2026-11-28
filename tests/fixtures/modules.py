"""Synthetic (fake) module implementations for tests.

Implements the :class:`core.contracts.protocol.SecurityModule` protocol using
only synthetic data. Never touches the live system.
"""

from __future__ import annotations

from typing import Any

from core.contracts import ModuleResult, ModuleStatus
from core.contracts.protocol import SecurityModule


class FakeModule(SecurityModule):
    """A protocol-conformant module backed by synthetic, configurable behavior."""

    def __init__(
        self,
        *,
        module_id: str = "synthetic_mod",
        module_version: str = "1.0.0",
        result: ModuleResult | None = None,
        raise_on_run: bool = False,
    ) -> None:
        self.module_id = module_id
        self.module_version = module_version
        self._result = result
        self.raise_on_run = raise_on_run
        self.calls: list[dict[str, Any]] = []

    def describe(self) -> dict[str, Any]:
        return {
            "id": self.module_id,
            "name": "Synthetic Module",
            "version": self.module_version,
            "description": "Fixture-only module for harness tests.",
            "platform": {"os": "macos", "architectures": ["arm64", "x86_64"]},
            "execution": {"mode": "snapshot", "read_only": True, "timeout": 30},
            "permissions": {
                "root": "optional",
                "full_disk_access": "optional",
                "notes": "No real permissions required.",
            },
            "dependencies": [],
            "outputs": ["observation"],
            "read_only": True,
        }

    async def run(
        self,
        context: dict[str, Any],
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        self.calls.append({"context": dict(context), "options": dict(options or {})})
        if self.raise_on_run:
            raise RuntimeError("synthetic module failure")
        if self._result is not None:
            return self._result
        return ModuleResult(
            module_id=self.module_id,
            module_version=self.module_version,
            started_at="2026-11-27T10:14:55Z",
            completed_at="2026-11-27T10:14:56Z",
            status=ModuleStatus.SUCCESS,
            observations=[],
            findings=[],
            evidence=[],
            warnings=[],
            errors=[],
            collection_gaps=[],
            statistics={"synthetic": True},
        )


def make_module(**overrides) -> FakeModule:
    """Build a :class:`FakeModule` with optional keyword overrides."""
    return FakeModule(**overrides)
