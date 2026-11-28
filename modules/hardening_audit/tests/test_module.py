"""Tests for the HardeningAudit module entry point."""

from __future__ import annotations

import asyncio

from hardening_audit.models import CheckResult, HardeningOutcome
from hardening_audit.module import create_module

from core.contracts import CollectionGap, ModuleResult
from core.contracts.enums import ModuleStatus


def _run(coro):
    return asyncio.run(coro)


def test_describe():
    module = create_module()
    info = module.describe()
    assert info["id"] == "hardening_audit"
    assert info["name"] == "HardeningAudit"


async def fake_success(executor, **kwargs):
    return HardeningOutcome(
        checks=[
            CheckResult(
                check="sip",
                enabled=True,
                status="enabled",
                source="/usr/bin/csrutil",
                detail="ok",
            )
        ]
    )


async def fake_with_gap(executor, **kwargs):
    return HardeningOutcome(
        checks=[
            CheckResult(
                check="sip", enabled=None, status="unknown", error="csrutil missing"
            )
        ],
        gaps=[
            CollectionGap(
                resource="hardening_check:sip",
                reason="csrutil missing",
                required_permission="root",
            )
        ],
    )


def test_run_success(monkeypatch):
    module = create_module()
    monkeypatch.setattr("hardening_audit.module.collect_all", fake_success)
    monkeypatch.setattr("hardening_audit.module.run_detections", lambda obs: [])
    monkeypatch.setattr("hardening_audit.module.normalize_outcome", lambda o: [])

    result = _run(module.run({"module_id": "hardening_audit"}, {}))
    assert isinstance(result, ModuleResult)
    assert result.status == ModuleStatus.SUCCESS
    assert result.statistics["checks"] == 1


def test_run_partial_when_check_unavailable(monkeypatch):
    module = create_module()
    monkeypatch.setattr("hardening_audit.module.collect_all", fake_with_gap)
    monkeypatch.setattr("hardening_audit.module.run_detections", lambda obs: [])
    monkeypatch.setattr("hardening_audit.module.normalize_outcome", lambda o: [])

    result = _run(module.run({}, {}))
    assert result.status == ModuleStatus.PARTIAL
    assert result.collection_gaps
    assert result.collection_gaps[0].resource == "hardening_check:sip"
