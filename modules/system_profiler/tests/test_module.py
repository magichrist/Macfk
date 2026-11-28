"""Tests for the SystemProfiler module entry point."""

from __future__ import annotations

import asyncio

from system_profiler.detections import run_detections
from system_profiler.models import SystemProfileOutcome
from system_profiler.module import create_module
from system_profiler.normalizer import normalize_outcome

from core.contracts import CollectionGap, ModuleResult
from core.contracts.enums import Confidence, ModuleStatus, Severity


def _run(coro):
    return asyncio.run(coro)


def _posture(enabled, error=None):
    from system_profiler.models import PostureCheck

    return PostureCheck(
        check="sip",
        enabled=enabled,
        status="enabled" if enabled else "disabled",
        source="/usr/bin/csrutil",
        detail="ok",
        error=error,
    )


def test_describe():
    module = create_module()
    info = module.describe()
    assert info["id"] == "system_profiler"
    assert info["name"] == "SystemProfiler"


async def _fake_collect_all(outcome, executor=None, **kwargs):
    return outcome


def test_run_success(monkeypatch):
    module = create_module()
    outcome = SystemProfileOutcome(posture_checks=[_posture(True)])

    monkeypatch.setattr(
        "system_profiler.module.collect_all",
        lambda executor=None, **kwargs: _fake_collect_all(outcome, executor),
    )
    monkeypatch.setattr("system_profiler.module.run_detections", lambda obs: [])
    monkeypatch.setattr("system_profiler.module.normalize_outcome", lambda o: [])

    result = _run(module.run({"module_id": "system_profiler"}, {}))
    assert isinstance(result, ModuleResult)
    assert result.status == ModuleStatus.SUCCESS
    assert result.module_id == "system_profiler"
    assert result.statistics["posture_checks"] == 1


def test_run_partial_when_posture_unavailable(monkeypatch):
    module = create_module()
    outcome = SystemProfileOutcome(
        posture_checks=[_posture(None, error="csrutil missing")],
        gaps=[
            CollectionGap(
                resource="system_profiler:posture:sip",
                reason="csrutil missing",
                required_permission="root",
            )
        ],
        errors=["posture check sip could not complete: csrutil missing"],
    )
    monkeypatch.setattr(
        "system_profiler.module.collect_all",
        lambda executor=None, **kwargs: _fake_collect_all(outcome, executor),
    )
    monkeypatch.setattr("system_profiler.module.run_detections", lambda obs: [])
    monkeypatch.setattr("system_profiler.module.normalize_outcome", lambda o: [])

    result = _run(module.run({"module_id": "system_profiler"}, {}))
    assert result.status == ModuleStatus.PARTIAL
    assert result.collection_gaps
    assert result.collection_gaps[0].resource == "system_profiler:posture:sip"


def _posture_observation(enabled) -> dict:
    return {
        "observation_id": "obs-posture",
        "module_id": "system_profiler",
        "source": "/usr/bin/csrutil",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "posture_check",
        "object_identifier": "system_profiler:posture:sip",
        "attributes": {"check": "sip", "enabled": enabled, "status": "unknown"},
        "evidence_reference": None,
    }


def test_unavailable_posture_never_reported_as_secure():
    """enabled=None posture checks are observations with enabled=None, never findings."""
    outcome = SystemProfileOutcome(
        posture_checks=[_posture(None, error="csrutil missing")]
    )
    observations = normalize_outcome(outcome)
    posture_obs = [o for o in observations if o["object_type"] == "posture_check"]
    assert posture_obs
    assert posture_obs[0]["attributes"]["enabled"] is None
    # An unavailable check matches no rule (enabled=None is not enabled=False),
    # so it is reported as incomplete, never as secure.
    assert run_detections(observations) == []


def test_run_detections_rosetta_active_produces_info_finding():
    observation = {
        "observation_id": "obs-arch",
        "module_id": "system_profiler",
        "source": "uname",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "system_architecture",
        "object_identifier": "system:architecture",
        "attributes": {"machine_arch": "arm64", "rosetta_active": True},
        "evidence_reference": None,
    }
    findings = run_detections([observation])
    assert any(f.rule_id == "MAC-SYSPROF-001" for f in findings)
    f = next(f for f in findings if f.rule_id == "MAC-SYSPROF-001")
    assert f.severity == Severity.INFO
    assert f.confidence == Confidence.HIGH


def test_run_detections_rosetta_inactive_no_finding():
    observation = {
        "observation_id": "obs-arch",
        "module_id": "system_profiler",
        "source": "uname",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "system_architecture",
        "object_identifier": "system:architecture",
        "attributes": {"machine_arch": "arm64", "rosetta_active": False},
        "evidence_reference": None,
    }
    assert run_detections([observation]) == []


def test_run_detections_intel_no_finding():
    observation = {
        "observation_id": "obs-arch",
        "module_id": "system_profiler",
        "source": "uname",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "system_architecture",
        "object_identifier": "system:architecture",
        "attributes": {"machine_arch": "x86_64", "rosetta_active": None},
        "evidence_reference": None,
    }
    assert run_detections([observation]) == []
