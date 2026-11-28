"""Tests for the execution engine (T-01-02).

Uses in-process test doubles; nothing depends on the developer's live Mac.
"""

import asyncio
from datetime import UTC

import pytest

from core.contracts import ModuleResult
from core.contracts.enums import ModuleStatus
from core.execution.engine import ExecutionEngine, ProgressEvent


def _now() -> str:
    from datetime import datetime

    return datetime.now(UTC).isoformat()


class _FakeModule:
    """A test double implementing the SecurityModule protocol surface."""

    def __init__(self, module_id="fake", mode="success"):
        self.module_id = module_id
        self.mode = mode
        self.calls = []

    def describe(self):
        return {"id": self.module_id}

    async def run(self, context, options):
        self.calls.append((dict(context), dict(options)))
        if self.mode == "timeout":
            await asyncio.sleep(60)
            return _success_result()
        if self.mode == "raise":
            raise RuntimeError("boom")
        if self.mode == "bad_result":
            return "not a module result"
        return _success_result()


def _success_result() -> ModuleResult:
    return ModuleResult(
        module_id="fake",
        module_version="1.0.0",
        started_at=_now(),
        completed_at=_now(),
        status=ModuleStatus.SUCCESS,
        observations=[],
        findings=[],
        evidence=[],
        warnings=[],
        errors=[],
        collection_gaps=[],
        statistics={},
    )


def _run(coro):
    return asyncio.run(coro)


def test_happy_path_returns_module_result() -> None:
    engine = ExecutionEngine(max_concurrency=2, default_timeout=10.0)
    module = _FakeModule(mode="success")
    result = _run(
        engine.run_module(
            module,
            context={"module_id": "fake", "module_version": "1.0.0"},
            options={"foo": 1},
        )
    )
    assert isinstance(result, ModuleResult)
    assert result.status == ModuleStatus.SUCCESS
    assert result.module_id == "fake"
    assert len(module.calls) == 1
    assert module.calls[0][1] == {"foo": 1}


def test_progress_events_emitted() -> None:
    engine = ExecutionEngine()
    module = _FakeModule(mode="success")
    events = []

    def on_progress(event: ProgressEvent) -> None:
        events.append(event)

    _run(
        engine.run_module(
            module,
            context={"module_id": "fake", "module_version": "1.0.0"},
            on_progress=on_progress,
        )
    )
    assert [e.message for e in events] == ["starting", "completed"]
    assert events[0].percent == 0.0
    assert events[1].percent == 100.0


def test_timeout_returns_failed_not_hang() -> None:
    engine = ExecutionEngine(default_timeout=0.2)
    module = _FakeModule(mode="timeout")
    result = _run(
        engine.run_module(
            module,
            context={"module_id": "fake", "module_version": "1.0.0"},
        )
    )
    assert result.status == ModuleStatus.FAILED
    assert "timeout" in " ".join(result.errors).lower()
    assert result.completed_at >= result.started_at


def test_module_exception_returns_failed_with_error() -> None:
    engine = ExecutionEngine()
    module = _FakeModule(mode="raise")
    result = _run(
        engine.run_module(
            module,
            context={"module_id": "fake", "module_version": "1.0.0"},
        )
    )
    assert result.status == ModuleStatus.FAILED
    assert any("boom" in e for e in result.errors)
    assert "RuntimeError" in " ".join(result.errors)


def test_bad_result_type_returns_failed() -> None:
    engine = ExecutionEngine()
    module = _FakeModule(mode="bad_result")
    result = _run(
        engine.run_module(
            module,
            context={"module_id": "fake", "module_version": "1.0.0"},
        )
    )
    assert result.status == ModuleStatus.FAILED
    assert any("ModuleResult" in e for e in result.errors)


def test_cancellation_returns_failed() -> None:
    engine = ExecutionEngine(default_timeout=30.0)
    module = _FakeModule(mode="timeout")

    async def _go() -> ModuleResult:
        task = asyncio.create_task(
            engine.run_module(
                module,
                context={"module_id": "fake", "module_version": "1.0.0"},
            )
        )
        await asyncio.sleep(0.05)
        await engine.cancel("fake")
        return await task

    result = _run(_go())
    assert result.status == ModuleStatus.FAILED
    assert any("cancelled" in e.lower() for e in result.errors)


def test_concurrency_limit_respected() -> None:
    engine = ExecutionEngine(max_concurrency=2, default_timeout=5.0)
    peak = 0
    current = 0
    lock = asyncio.Lock()

    async def _run_module(module_id: str) -> ModuleResult:
        nonlocal peak, current
        async with lock:
            current += 1
            peak = max(peak, current)
        await asyncio.sleep(0.1)
        async with lock:
            current -= 1
        return _success_result()

    class _HoldModule(_FakeModule):
        async def run(self, context, options):
            return await _run_module(str(context.get("module_id")))

    async def _go() -> list[ModuleResult]:
        modules = [_HoldModule(module_id=f"m{i}") for i in range(5)]
        return await asyncio.gather(
            *[
                engine.run_module(
                    m, context={"module_id": m.module_id, "module_version": "1.0.0"}
                )
                for m in modules
            ]
        )

    results = _run(_go())
    assert all(r.status == ModuleStatus.SUCCESS for r in results)
    assert peak <= 2, f"concurrency peaked at {peak} > max_concurrency 2"


def test_default_timeout_is_configurable() -> None:
    engine = ExecutionEngine(default_timeout=42.0)
    assert engine._default_timeout == 42.0


def test_max_concurrency_must_be_positive() -> None:
    with pytest.raises(ValueError):
        ExecutionEngine(max_concurrency=0)
