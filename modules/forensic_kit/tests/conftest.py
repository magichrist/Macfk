"""Shared synthetic fixtures for ForensicKit tests."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path

import pytest

from core.evidence.evidence_manager import EvidenceManager
from core.execution.subprocess_runner import SubprocessResult
from modules.forensic_kit.collector import ForensicCollector


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@pytest.fixture
def evidence_root(tmp_path: Path) -> Path:
    return tmp_path / "evidence_store"


@pytest.fixture
def evidence_manager(evidence_root: Path) -> EvidenceManager:
    return EvidenceManager(evidence_root=evidence_root)


@pytest.fixture
def collector(evidence_manager: EvidenceManager) -> ForensicCollector:
    return ForensicCollector(evidence_manager=evidence_manager)


class FakeRunCommand:
    """Deterministic stand-in for core.execution.subprocess_runner.run_command."""

    def __init__(self, default: SubprocessResult | None = None) -> None:
        self.calls: list[tuple[list[str], float, int]] = []
        self.default = default or SubprocessResult(
            command=[],
            exit_code=0,
            stdout="",
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
        )
        self._by_command: dict[tuple[str, ...], SubprocessResult] = {}

    def set(self, command: list[str], result: SubprocessResult) -> None:
        self._by_command[tuple(command)] = result

    async def __call__(
        self,
        command: list[str],
        *,
        timeout: float = 30.0,
        max_output: int = 1_048_576,
        capture_version: bool = False,
    ) -> SubprocessResult:
        self.calls.append((list(command), timeout, max_output))
        return self._by_command.get(tuple(command), self.default)


def run_async(coro):
    return asyncio.run(coro)
