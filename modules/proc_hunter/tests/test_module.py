"""Tests for the ProcHunter module entry point."""

from __future__ import annotations

import asyncio

from proc_hunter.module import create_module

from core.contracts import Finding, ModuleResult
from core.contracts.enums import Confidence, ModuleStatus, Severity


def _run(coro):
    return asyncio.run(coro)


def _empty_outcome():
    async def _collect(context, options):
        class O:
            processes = []
            executables = {}
            code_signing = {}
            gaps = []
            errors = []

        return O()

    return _collect


def test_describe():
    module = create_module()
    info = module.describe()
    assert info["id"] == "proc_hunter"
    assert info["name"] == "ProcHunter"
    assert info["version"] == "1.0.0"
    assert info["read_only"] is True
    assert info["execution"]["mode"] == "snapshot"
    assert info["permissions"]["root"] == "optional"
    assert info["permissions"]["full_disk_access"] == "optional"


def test_run_success_passthrough(monkeypatch):
    module = create_module()

    class FakeDetections:
        available = True
        load_error = None
        rejected_rules = []

        def evaluate_many(self, observations):
            return []

    monkeypatch.setattr("proc_hunter.module.collect", _empty_outcome())
    monkeypatch.setattr(
        "proc_hunter.module.normalize_outcome",
        lambda outcome, module_id, module_version: ([], []),
    )
    monkeypatch.setattr(
        "proc_hunter.module.ProcDetections", lambda *a, **k: FakeDetections()
    )

    result = _run(
        module.run(
            {
                "module_id": "proc_hunter",
                "module_version": "1.0.0",
                "started_at": "2026-01-01T00:00:00+00:00",
            },
            {},
        )
    )

    assert isinstance(result, ModuleResult)
    assert result.status == ModuleStatus.SUCCESS
    assert result.module_id == "proc_hunter"
    assert result.observations == []
    assert result.findings == []
    assert result.collection_gaps == []
    assert result.errors == []
    assert result.statistics["processes"] == 0


def test_run_partial_when_gaps(monkeypatch):
    module = create_module()

    class FakeDetections:
        available = True
        load_error = None
        rejected_rules = []

        def evaluate_many(self, observations):
            return []

    async def _collect_with_gaps(context, options):
        class O:
            processes = []
            executables = {}
            code_signing = {}
            gaps = [
                {
                    "resource": "/usr/bin/private-framework",
                    "reason": "directory unreadable",
                    "required_permission": "root",
                }
            ]
            errors = []

        return O()

    monkeypatch.setattr("proc_hunter.module.collect", _collect_with_gaps)
    monkeypatch.setattr(
        "proc_hunter.module.normalize_outcome",
        lambda outcome, module_id, module_version: ([], []),
    )
    monkeypatch.setattr(
        "proc_hunter.module.ProcDetections", lambda *a, **k: FakeDetections()
    )

    result = _run(module.run({}, {}))

    assert result.status == ModuleStatus.PARTIAL
    assert len(result.collection_gaps) == 1
    assert result.collection_gaps[0].resource == "/usr/bin/private-framework"
    assert result.collection_gaps[0].required_permission == "root"


def test_run_detection_disabled(monkeypatch):
    module = create_module()

    instantiated = []

    class FakeDetections:
        def __init__(self, *a, **k):
            instantiated.append(True)

        available = True
        load_error = None
        rejected_rules = []

        def evaluate_many(self, observations):
            return []

    monkeypatch.setattr("proc_hunter.module.collect", _empty_outcome())
    monkeypatch.setattr(
        "proc_hunter.module.normalize_outcome",
        lambda outcome, module_id, module_version: ([], []),
    )
    monkeypatch.setattr("proc_hunter.module.ProcDetections", FakeDetections)

    result = _run(module.run({}, {"detection": {"enabled": False}}))
    assert instantiated == []  # detection engine not constructed when disabled
    assert result.status == ModuleStatus.SUCCESS
    assert result.findings == []


def test_run_detection_unavailable_no_crash(monkeypatch):
    module = create_module()

    class FakeDetections:
        available = False
        load_error = "rules dir missing"
        rejected_rules = []

        def evaluate_many(self, observations):
            return []

    monkeypatch.setattr("proc_hunter.module.collect", _empty_outcome())
    monkeypatch.setattr(
        "proc_hunter.module.normalize_outcome",
        lambda outcome, module_id, module_version: ([], []),
    )
    monkeypatch.setattr(
        "proc_hunter.module.ProcDetections", lambda *a, **k: FakeDetections()
    )

    result = _run(module.run({}, {}))
    assert result.status == ModuleStatus.SUCCESS
    assert result.findings == []
    assert any("detection rules unavailable" in w for w in result.warnings)


def test_run_carries_findings(monkeypatch):
    module = create_module()

    finding = Finding(
        finding_id="finding-1",
        rule_id="MAC-PROC-002",
        module_id="proc_hunter",
        title="Unsigned executable running from a temporary or user-writable directory",
        description="desc",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        status="new",
        first_seen="2026-01-01T00:00:00+00:00",
    )

    class FakeDetections:
        available = True
        load_error = None
        rejected_rules = []

        def evaluate_many(self, observations):
            return [finding]

    monkeypatch.setattr("proc_hunter.module.collect", _empty_outcome())
    monkeypatch.setattr(
        "proc_hunter.module.normalize_outcome",
        lambda outcome, module_id, module_version: ([], []),
    )
    monkeypatch.setattr(
        "proc_hunter.module.ProcDetections", lambda *a, **k: FakeDetections()
    )

    result = _run(module.run({}, {}))
    assert result.status == ModuleStatus.SUCCESS
    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "MAC-PROC-002"
    assert result.statistics["findings"] == 1
