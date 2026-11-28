"""Baseline engine (T-07-06).

Snapshots, comparison, versioning, and scope scoping. Synthetic observations
only; no single-machine baseline is assumed universal.
"""

from __future__ import annotations

from core.baselines.engine import (
    BaselineDiff,
    BaselineEngine,
    BaselineScope,
    BaselineSnapshot,
)
from core.contracts import Observation


def _scope(os_build="23A100", hardware="arm64", user="alice", config=None):
    return BaselineScope(
        os_build=os_build, hardware=hardware, user=user, config=config or {}
    )


def _obs(observation_id, object_type, object_identifier, attributes=None):
    return Observation(
        observation_id=observation_id,
        module_id="vuln_hunter",
        source="test",
        timestamp="2026-01-01T00:00:00+00:00",
        object_type=object_type,
        object_identifier=object_identifier,
        attributes=attributes or {},
    )


def _processes(names):
    return [
        _obs(f"obs-{i}", "process", name, {"path": f"/usr/bin/{name}", "user": "root"})
        for i, name in enumerate(names)
    ]


def test_create_snapshot_categorizes_observations():
    engine = BaselineEngine()
    scope = _scope()
    snap = engine.create_snapshot(
        _processes(["mdworker", "WindowServer"])
        + [
            _obs(
                "obs-app",
                "application",
                "com.apple.Safari",
                {"name": "Safari", "version": "18.0"},
            )
        ],
        scope,
    )
    assert snap.version == "v1"
    assert snap.scope.os_build == "23A100"
    assert set(snap.processes) == {"mdworker", "WindowServer"}
    assert snap.applications["com.apple.Safari"]["version"] == "18.0"


def test_create_snapshot_empty():
    engine = BaselineEngine()
    snap = engine.create_snapshot([], _scope())
    assert snap.processes == {}
    assert snap.applications == {}
    assert snap.version == "v1"


def test_compare_identical_state_no_changes():
    engine = BaselineEngine()
    scope = _scope()
    procs = _processes(["mdworker", "WindowServer"])
    baseline = engine.create_snapshot(procs, scope, version="v1")
    diff = engine.compare(procs, baseline)
    assert isinstance(diff, BaselineDiff)
    assert diff.has_changes is False
    assert diff.processes_added == []
    assert diff.processes_removed == []


def test_compare_changed_process_set_produces_diff():
    """A changed process set produces a baseline-diff finding candidate."""
    engine = BaselineEngine()
    scope = _scope()
    baseline = engine.create_snapshot(
        _processes(["mdworker", "WindowServer"]), scope, version="v1"
    )
    current = _processes(["mdworker", "UnknownProcess"])
    diff = engine.compare(current, baseline)
    assert diff.has_changes is True
    assert "UnknownProcess" in diff.processes_added
    assert "WindowServer" in diff.processes_removed


def test_diff_finding_none_when_no_changes():
    engine = BaselineEngine()
    scope = _scope()
    procs = _processes(["mdworker"])
    baseline = engine.create_snapshot(procs, scope)
    diff = engine.compare(procs, baseline)
    assert engine.diff_finding(diff, baseline) is None


def test_diff_finding_produced_when_changes():
    engine = BaselineEngine()
    scope = _scope()
    baseline = engine.create_snapshot(_processes(["mdworker"]), scope, version="v1")
    diff = engine.compare(_processes(["UnknownProcess"]), baseline)
    finding = engine.diff_finding(diff, baseline)
    assert finding is not None
    assert finding.title == "Baseline drift detected"
    assert finding.severity.value == "MEDIUM"
    assert finding.confidence.value == "MEDIUM"
    assert "UnknownProcess" in finding.description
    assert "investigation lead, not automatic proof" in finding.explanation


def test_applies_to_same_scope_true_different_scope_false():
    """A baseline is scoped; it is never assumed universal across machines."""
    engine = BaselineEngine()
    snap_a = BaselineSnapshot(
        version="v1",
        scope=_scope(os_build="23A100", hardware="arm64", user="alice"),
        created_at="t",
    )
    BaselineSnapshot(
        version="v1",
        scope=_scope(os_build="23A200", hardware="arm64", user="alice"),
        created_at="t",
    )
    assert (
        engine.applies_to(
            snap_a, _scope(os_build="23A100", hardware="arm64", user="alice")
        )
        is True
    )
    assert (
        engine.applies_to(
            snap_a, _scope(os_build="23A200", hardware="arm64", user="alice")
        )
        is False
    )
    assert (
        engine.applies_to(
            snap_a, _scope(os_build="23A100", hardware="x86_64", user="alice")
        )
        is False
    )


def test_compare_scope_mismatch_flagged():
    engine = BaselineEngine()
    baseline = engine.create_snapshot(
        _processes(["mdworker"]), _scope(os_build="23A100")
    )
    diff = engine.compare(
        _processes(["mdworker"]),
        baseline,
        current_scope=_scope(os_build="23A200"),
    )
    assert diff.scope_mismatched is True
    assert diff.has_changes is True
