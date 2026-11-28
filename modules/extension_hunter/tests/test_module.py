"""Tests for the ExtensionHunter module entry point."""

from __future__ import annotations

import asyncio

from extension_hunter.detections import run_detections
from extension_hunter.models import ExtensionInfo, ExtensionOutcome
from extension_hunter.module import create_module

from core.contracts import CollectionGap, ModuleResult
from core.contracts.enums import ModuleStatus


def _run(coro):
    return asyncio.run(coro)


async def _fake_collect_all(outcome, executor=None, **kwargs):
    return outcome


def test_describe():
    module = create_module()
    info = module.describe()
    assert info["id"] == "extension_hunter"
    assert info["name"] == "ExtensionHunter"


def test_run_success(monkeypatch):
    module = create_module()
    outcome = ExtensionOutcome(
        system_extensions=[
            ExtensionInfo(
                bundle_id="cn.wch.CH34xVCPDriver",
                team_id="5JZGQTGU4W",
                version="1.0/1",
                state="activated enabled",
                type="driver_extension",
                signed=True,
                is_apple=False,
            )
        ]
    )

    monkeypatch.setattr(
        "extension_hunter.module.collect_all",
        lambda executor=None, **kwargs: _fake_collect_all(outcome, executor),
    )
    monkeypatch.setattr(
        "extension_hunter.module.run_detections", lambda obs, **kwargs: []
    )
    monkeypatch.setattr("extension_hunter.module.normalize_outcome", lambda o: [])

    result = _run(module.run({"module_id": "extension_hunter"}, {}))
    assert isinstance(result, ModuleResult)
    assert result.status == ModuleStatus.SUCCESS
    assert result.statistics["system_extensions"] == 1


def test_run_partial_when_collection_gap(monkeypatch):
    module = create_module()
    outcome = ExtensionOutcome(
        system_extensions=[],
        gaps=[
            CollectionGap(
                resource="extension_hunter:system_extensions",
                reason="systemextensionsctl failed",
                required_permission="root",
            )
        ],
    )
    monkeypatch.setattr(
        "extension_hunter.module.collect_all",
        lambda executor=None, **kwargs: _fake_collect_all(outcome, executor),
    )
    monkeypatch.setattr(
        "extension_hunter.module.run_detections", lambda obs, **kwargs: []
    )
    monkeypatch.setattr("extension_hunter.module.normalize_outcome", lambda o: [])

    result = _run(module.run({"module_id": "extension_hunter"}, {}))
    assert result.status == ModuleStatus.PARTIAL
    assert result.collection_gaps
    assert result.collection_gaps[0].resource == "extension_hunter:system_extensions"


def test_unsigned_extension_is_finding_not_fact():
    observation = {
        "observation_id": "obs-1",
        "module_id": "extension_hunter",
        "source": "systemextensionsctl",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "driver_extension",
        "object_identifier": "cn.wch.CH34xVCPDriver",
        "attributes": {
            "bundle_id": "cn.wch.CH34xVCPDriver",
            "team_id": "5JZGQTGU4W",
            "type": "driver_extension",
            "signed": False,
            "is_apple": False,
        },
        "evidence_reference": None,
    }
    findings = run_detections([observation], trusted_teams=[])
    assert any(f.rule_id == "EXT-PY-001" for f in findings)
    f = next(f for f in findings if f.rule_id == "EXT-PY-001")
    assert "not a fact of compromise" in f.description
