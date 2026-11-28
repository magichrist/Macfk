"""Tests for the PrivacyHunter module entry point."""

from __future__ import annotations

import asyncio

from privacy_hunter.models import CollectionOutcome
from privacy_hunter.module import create_module

from core.contracts import ModuleResult
from core.contracts.enums import ModuleStatus


def _run(coro):
    return asyncio.run(coro)


def test_describe():
    module = create_module()
    info = module.describe()
    assert info["id"] == "privacy_hunter"
    assert info["name"] == "PrivacyHunter"


def test_run_success_passthrough(monkeypatch):
    module = create_module()
    observations = [
        {
            "observation_id": "obs-1",
            "module_id": "privacy_hunter",
            "source": "tcc_db",
            "timestamp": "2026-01-01T00:00:00+00:00",
            "object_type": "tcc_permission",
            "object_identifier": "com.example.app/Accessibility",
            "attributes": {"purpose": "Accessibility", "granted": True},
            "evidence_reference": None,
        }
    ]

    async def fake_collect_all(executor):
        return CollectionOutcome(entries=[], apps={})

    monkeypatch.setattr("privacy_hunter.module.collect_all", fake_collect_all)
    monkeypatch.setattr("privacy_hunter.module.run_detections", lambda obs: [])
    monkeypatch.setattr(
        "privacy_hunter.module.normalize_outcome", lambda outcome: observations
    )

    result = _run(
        module.run({"module_id": "privacy_hunter", "module_version": "1.0.0"}, {})
    )

    assert isinstance(result, ModuleResult)
    assert result.status == ModuleStatus.SUCCESS
    assert result.module_id == "privacy_hunter"
    assert len(result.observations) == 1
    assert result.errors == []
    assert result.collection_gaps == []


def test_run_partial_when_gaps(monkeypatch):
    module = create_module()
    from core.contracts import CollectionGap

    async def fake_collect_all(executor):
        return CollectionOutcome(
            entries=[],
            apps={},
            gaps=[
                CollectionGap(
                    resource="tcc_database",
                    reason="unreadable",
                    required_permission="full_disk_access",
                )
            ],
        )

    monkeypatch.setattr("privacy_hunter.module.collect_all", fake_collect_all)
    monkeypatch.setattr("privacy_hunter.module.run_detections", lambda obs: [])
    monkeypatch.setattr("privacy_hunter.module.normalize_outcome", lambda outcome: [])

    result = _run(module.run({}, {}))

    assert result.status == ModuleStatus.PARTIAL
    assert result.collection_gaps
    assert result.collection_gaps[0].resource == "tcc_database"


def test_run_detection_findings_carried(monkeypatch):
    module = create_module()
    from core.contracts import Finding
    from core.contracts.enums import Confidence, Severity

    finding = Finding(
        finding_id="finding-1",
        rule_id="MAC-PRIV-001",
        module_id="privacy_hunter",
        title="test finding",
        description="desc",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        status="new",
        first_seen="2026-01-01T00:00:00+00:00",
        last_seen="2026-01-01T00:00:00+00:00",
    )

    async def fake_collect_all(executor):
        return CollectionOutcome(entries=[], apps={})

    monkeypatch.setattr("privacy_hunter.module.collect_all", fake_collect_all)
    monkeypatch.setattr("privacy_hunter.module.run_detections", lambda obs: [finding])
    monkeypatch.setattr("privacy_hunter.module.normalize_outcome", lambda outcome: [])

    result = _run(module.run({}, {}))
    assert result.status == ModuleStatus.SUCCESS
    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "MAC-PRIV-001"
    assert result.statistics["findings"] == 1
