"""Tests for the SecurityModule protocol."""

import asyncio
from typing import Any

from core.contracts.models import ModuleResult
from core.contracts.protocol import SecurityModule


class CompleteModule:
    def describe(self) -> dict[str, Any]:
        return {"id": "sample"}

    async def run(
        self, context: dict[str, Any], options: dict[str, Any]
    ) -> ModuleResult:
        return ModuleResult(
            module_id="sample",
            module_version="1.0.0",
            started_at="2026-11-27T10:14:55Z",
            completed_at="2026-11-27T10:15:00Z",
            status="SUCCESS",
        )


class MissingRunModule:
    def describe(self) -> dict[str, Any]:
        return {"id": "sample"}


def test_complete_module_implements_protocol() -> None:
    assert isinstance(CompleteModule(), SecurityModule)


def test_module_missing_run_does_not_implement_protocol() -> None:
    assert not isinstance(MissingRunModule(), SecurityModule)


def test_protocol_run_returns_module_result() -> None:
    module = CompleteModule()
    result = asyncio.run(module.run({}, {}))
    assert isinstance(result, ModuleResult)
    assert result.status.value == "SUCCESS"
