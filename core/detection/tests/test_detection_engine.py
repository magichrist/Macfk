"""Tests for the Detection Engine (T-01-10).

Synthetic fixtures only; nothing depends on the developer's live Mac.
"""

import json
import shutil
import tempfile
from pathlib import Path

import jsonschema

from core.contracts import Observation
from core.contracts.enums import Confidence, Severity
from core.detection.engine import DetectionEngine

RULES_DIR = Path(__file__).parent / "fixtures" / "rules"


def _observation(module_id: str = "persistence_hunter", **attributes) -> Observation:
    return Observation(
        observation_id="obs-1",
        module_id=module_id,
        source="launchctl",
        timestamp="2026-01-01T00:00:00+00:00",
        object_type="launchd_job",
        object_identifier="/Library/LaunchAgents/com.example.plist",
        attributes=attributes,
        evidence_reference="evidence:launchd-plist",
    )


def _copy_rules(*subdirs) -> Path:
    tmp = Path(tempfile.mkdtemp())
    for sub in subdirs:
        shutil.copytree(RULES_DIR / sub, tmp / sub)
    return tmp


def test_loads_sample_rule_from_first_md() -> None:
    engine = DetectionEngine(RULES_DIR / "valid")
    assert "MAC-PERSIST-001" in engine._rules
    rule = engine._rules["MAC-PERSIST-001"]
    # First.md §7.1 writes "high" lowercase; engine normalizes to enum case.
    assert rule["severity"] == "HIGH"
    assert rule["confidence"] == "HIGH"


def test_sample_rule_evaluates_matching_observation() -> None:
    # First.md §7.1 sample rule: executable under /tmp AND persistence enabled.
    engine = DetectionEngine(RULES_DIR / "valid")
    obs = _observation(
        executable={"path": "/tmp/evil.app"},
        persistence={"enabled": True},
    )
    findings = engine.evaluate(obs)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "MAC-PERSIST-001"
    assert finding.severity == Severity.HIGH
    assert finding.confidence == Confidence.HIGH
    assert finding.status == "new"
    assert finding.first_seen == finding.last_seen
    assert finding.related_observations == ["obs-1"]
    assert finding.evidence_references == ["evidence:launchd-plist"]
    jsonschema.validate(finding.model_dump(), _finding_schema())


def test_sample_rule_rejects_non_matching_observation() -> None:
    engine = DetectionEngine(RULES_DIR / "valid")
    obs = _observation(
        executable={"path": "/tmp/evil.app"},
        persistence={"enabled": False},  # condition fails
    )
    assert engine.evaluate(obs) == []

    obs = _observation(
        executable={"path": "/Applications/evil.app"},  # not under /tmp
        persistence={"enabled": True},
    )
    assert engine.evaluate(obs) == []


def test_rules_only_apply_to_declared_module() -> None:
    engine = DetectionEngine(RULES_DIR / "valid")
    obs = _observation(
        module_id="proc_hunter",
        executable={"path": "/tmp/evil.app"},
        persistence={"enabled": True},
    )
    assert engine.evaluate(obs) == []


def test_disabled_rule_is_skipped() -> None:
    tmp = _copy_rules("valid", "disabled")
    try:
        engine = DetectionEngine(tmp)
        assert "MAC-DISABLED-001" not in engine._rules
        obs = _observation(
            module_id="proc_hunter",
            object_identifier="/tmp/never",  # matches disabled rule's condition
        )
        assert engine.evaluate(obs) == []
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_malformed_rules_are_rejected() -> None:
    tmp = _copy_rules("invalid")
    try:
        engine = DetectionEngine(tmp, strict=False)
        assert len(engine.rejected) >= 2
        assert "MAC-BAD-001" not in engine._rules
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_malformed_rule_raises_in_strict_mode() -> None:
    tmp = _copy_rules("invalid")
    try:
        try:
            DetectionEngine(tmp, strict=True)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "strict mode should raise ValueError for malformed rules"
            )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _make_rule(rule_id, module, conditions, severity="LOW", confidence="LOW"):
    return {
        "id": rule_id,
        "name": rule_id,
        "version": 1,
        "severity": severity,
        "confidence": confidence,
        "scope": {"module": module},
        "conditions": conditions,
        "explanation": "x",
        "false_positive_notes": [],
        "recommended_actions": [],
        "references": [],
    }


def test_operators() -> None:
    engine = DetectionEngine(RULES_DIR / "valid")
    engine._rules.clear()
    engine._rules_by_module.clear()

    obs = _observation(
        module_id="proc_hunter",
        executable={"path": "/Applications/Safari.app"},
        code_signed=False,
        pid=4242,
        name="Safari",
    )

    engine._rules["R1"] = _make_rule(
        "R1",
        "proc_hunter",
        {
            "all": [
                {
                    "field": "attributes.code_signed",
                    "operator": "equals",
                    "value": False,
                }
            ]
        },
    )
    engine._rules_by_module["proc_hunter"] = [engine._rules["R1"]]
    assert [f.rule_id for f in engine.evaluate(obs)] == ["R1"]

    engine._rules["R2"] = _make_rule(
        "R2",
        "proc_hunter",
        {
            "all": [
                {"field": "attributes.pid", "operator": "is_over", "value": 1000},
                {"field": "attributes.pid", "operator": "less_than", "value": 9000},
            ]
        },
    )
    engine._rules_by_module["proc_hunter"].append(engine._rules["R2"])
    assert [f.rule_id for f in engine.evaluate(obs)] == ["R1", "R2"]

    engine._rules["R3"] = _make_rule(
        "R3",
        "proc_hunter",
        {
            "all": [
                {"field": "attributes.name", "operator": "matches", "value": "^Safari"}
            ]
        },
    )
    engine._rules_by_module["proc_hunter"].append(engine._rules["R3"])
    assert [f.rule_id for f in engine.evaluate(obs)] == ["R1", "R2", "R3"]

    engine._rules["R4"] = _make_rule(
        "R4",
        "proc_hunter",
        {
            "all": [
                {
                    "field": "attributes.missing_field",
                    "operator": "exists",
                    "value": True,
                }
            ]
        },
    )
    engine._rules_by_module["proc_hunter"].append(engine._rules["R4"])
    ids = [f.rule_id for f in engine.evaluate(obs)]
    assert ids == ["R1", "R2", "R3"]


def test_combinators_any_and_not() -> None:
    engine = DetectionEngine(RULES_DIR / "valid")
    engine._rules.clear()
    engine._rules_by_module.clear()

    obs = _observation(module_id="proc_hunter", name="safe.app")

    engine._rules["ANY-1"] = _make_rule(
        "ANY-1",
        "proc_hunter",
        {
            "any": [
                {"field": "attributes.name", "operator": "equals", "value": "nope"},
                {"field": "attributes.name", "operator": "equals", "value": "safe.app"},
            ]
        },
    )
    engine._rules["NOT-1"] = _make_rule(
        "NOT-1",
        "proc_hunter",
        {
            "not": [
                {"field": "attributes.name", "operator": "equals", "value": "safe.app"},
            ]
        },
    )
    engine._rules_by_module["proc_hunter"] = [
        engine._rules["ANY-1"],
        engine._rules["NOT-1"],
    ]
    ids = [f.rule_id for f in engine.evaluate(obs)]
    assert ids == ["ANY-1"]  # NOT-1 suppressed because name equals safe.app


def test_dedupe_with_finding_manager() -> None:
    from core.findings import FindingManager

    mgr = FindingManager()
    engine = DetectionEngine(RULES_DIR / "valid", finding_manager=mgr)
    obs = _observation(
        executable={"path": "/tmp/evil.app"},
        persistence={"enabled": True},
    )
    first = engine.evaluate(obs)[0]
    second = engine.evaluate(obs)[0]
    assert second.finding_id == first.finding_id
    assert second.last_seen > first.last_seen
    assert len(mgr.list()) == 1


def test_finding_manager_receives_severity_and_confidence() -> None:
    from core.findings import FindingManager

    mgr = FindingManager()
    engine = DetectionEngine(RULES_DIR / "valid", finding_manager=mgr)
    obs = _observation(
        executable={"path": "/tmp/evil.app"},
        persistence={"enabled": True},
    )
    finding = engine.evaluate(obs)[0]
    stored = mgr.get(finding.finding_id)
    assert stored is not None
    assert stored.severity == Severity.HIGH
    assert stored.confidence == Confidence.HIGH


def _finding_schema() -> dict:
    return json.loads(
        Path(__file__)
        .resolve()
        .parents[3]
        .joinpath("schemas", "finding.schema.json")
        .read_text()
    )
