"""Tests for FileHunter declarative detection rules (T-05-07).

Loads the real rules under ``rules/filesystem/`` through the shared
:class:`core.detection.engine.DetectionEngine` and asserts that:

- every rule loads and validates against the frozen schema,
- each rule fires on its regression fixture,
- false-positive protections hold (Applications binaries, non-executables),
- every rule declares at least one regression fixture.

Synthetic observations only.
"""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema

from core.contracts import Observation
from core.contracts.enums import Confidence, Severity
from core.detection.engine import DetectionEngine

RULES_DIR = Path(__file__).resolve().parents[3] / "rules" / "filesystem"
FIXTURES_DIR = Path(__file__).parent / "fixtures"

EXPECTED_FINDINGS = {
    "executable_in_temp_observation.json": "MAC-FILE-EXECUTABLE-IN-TEMP-001",
    "world_writable_executable_observation.json": "MAC-FILE-WORLD-WRITABLE-EXECUTABLE-001",
    "setuid_executable_observation.json": "MAC-FILE-SETUID-EXECUTABLE-001",
    "hidden_executable_observation.json": "MAC-FILE-HIDDEN-EXECUTABLE-001",
    "recently_created_suspicious_observation.json": "MAC-FILE-RECENTLY-CREATED-EXECUTABLE-001",
    "baseline_new_file_observation.json": "MAC-FILE-BASELINE-NEW-FILE-001",
}


def _obs_from_fixture(name: str) -> Observation:
    data = json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))
    return Observation(**data)


def test_rules_load_and_validate() -> None:
    engine = DetectionEngine(RULES_DIR, strict=True)
    for rule_id in EXPECTED_FINDINGS.values():
        assert rule_id in engine._rules, f"rule {rule_id} not loaded"
    assert len(engine.rejected) == 0, engine.rejected


def test_every_rule_has_regression_fixtures() -> None:
    engine = DetectionEngine(RULES_DIR, strict=True)
    for rule_id, rule in engine._rules.items():
        tests = rule.get("tests") or []
        assert tests, f"rule {rule_id} declares no regression fixtures"
        for test_path in tests:
            assert Path(test_path).is_file(), f"missing fixture {test_path}"


def test_executable_in_temp_produces_finding() -> None:
    engine = DetectionEngine(RULES_DIR, strict=True)
    findings = engine.evaluate(_obs_from_fixture("executable_in_temp_observation.json"))
    assert any(f.rule_id == "MAC-FILE-EXECUTABLE-IN-TEMP-001" for f in findings)


def test_world_writable_executable_produces_finding() -> None:
    engine = DetectionEngine(RULES_DIR, strict=True)
    findings = engine.evaluate(
        _obs_from_fixture("world_writable_executable_observation.json")
    )
    assert any(f.rule_id == "MAC-FILE-WORLD-WRITABLE-EXECUTABLE-001" for f in findings)


def test_setuid_executable_produces_finding() -> None:
    engine = DetectionEngine(RULES_DIR, strict=True)
    findings = engine.evaluate(_obs_from_fixture("setuid_executable_observation.json"))
    assert any(f.rule_id == "MAC-FILE-SETUID-EXECUTABLE-001" for f in findings)


def test_hidden_executable_produces_finding() -> None:
    engine = DetectionEngine(RULES_DIR, strict=True)
    findings = engine.evaluate(_obs_from_fixture("hidden_executable_observation.json"))
    assert any(f.rule_id == "MAC-FILE-HIDDEN-EXECUTABLE-001" for f in findings)


def test_recently_created_suspicious_produces_finding() -> None:
    engine = DetectionEngine(RULES_DIR, strict=True)
    findings = engine.evaluate(
        _obs_from_fixture("recently_created_suspicious_observation.json")
    )
    ids = {f.rule_id for f in findings}
    assert "MAC-FILE-RECENTLY-CREATED-EXECUTABLE-001" in ids


def test_baseline_new_file_produces_finding() -> None:
    engine = DetectionEngine(RULES_DIR, strict=True)
    findings = engine.evaluate(_obs_from_fixture("baseline_new_file_observation.json"))
    assert any(f.rule_id == "MAC-FILE-BASELINE-NEW-FILE-001" for f in findings)


# ------------------------------------------------------------------ false-positive protection


def test_executable_in_applications_not_flagged_as_temp() -> None:
    """Executables under /Applications are not /tmp drops."""
    engine = DetectionEngine(RULES_DIR, strict=True)
    obs = _obs_from_fixture("benign_application_observation.json")
    findings = engine.evaluate(obs)
    assert all(f.rule_id != "MAC-FILE-EXECUTABLE-IN-TEMP-001" for f in findings)


def test_non_executable_not_flagged() -> None:
    """A world-writable plain text file is not an executable finding."""
    engine = DetectionEngine(RULES_DIR, strict=True)
    obs = _obs_from_fixture("world_writable_executable_observation.json")
    obs.object_identifier = "/tmp/notes.txt"
    obs.attributes["file_type"] = "other"
    obs.attributes["permission_issues"] = ["world_writable"]
    findings = engine.evaluate(obs)
    assert all(f.rule_id != "MAC-FILE-WORLD-WRITABLE-EXECUTABLE-001" for f in findings)


def test_hidden_non_executable_not_flagged() -> None:
    """A hidden text file is not an executable finding."""
    engine = DetectionEngine(RULES_DIR, strict=True)
    obs = _obs_from_fixture("hidden_executable_observation.json")
    obs.attributes["file_type"] = "other"
    findings = engine.evaluate(obs)
    assert all(f.rule_id != "MAC-FILE-HIDDEN-EXECUTABLE-001" for f in findings)


def test_recently_created_normal_path_not_flagged() -> None:
    """A recently created file outside suspicious paths is not flagged."""
    engine = DetectionEngine(RULES_DIR, strict=True)
    obs = _obs_from_fixture("recently_created_suspicious_observation.json")
    obs.attributes["suspicious_path"] = False
    findings = engine.evaluate(obs)
    assert all(
        f.rule_id != "MAC-FILE-RECENTLY-CREATED-EXECUTABLE-001" for f in findings
    )


# ------------------------------------------------------------------ finding shape


def test_findings_have_explanation_and_actions() -> None:
    engine = DetectionEngine(RULES_DIR, strict=True)
    findings = engine.evaluate(_obs_from_fixture("setuid_executable_observation.json"))
    assert findings
    finding = findings[0]
    assert finding.rule_id == "MAC-FILE-SETUID-EXECUTABLE-001"
    assert finding.module_id == "file_hunter"
    assert finding.severity == Severity.HIGH
    assert finding.confidence == Confidence.HIGH
    assert finding.explanation
    assert finding.recommended_actions
    assert finding.evidence_references == ["file_hunter:file:obs-setuid-executable"]
    assert finding.status == "new"


def test_finding_conforms_to_schema() -> None:
    engine = DetectionEngine(RULES_DIR, strict=True)
    finding = engine.evaluate(_obs_from_fixture("setuid_executable_observation.json"))[
        0
    ]
    finding_schema = json.loads(
        Path(__file__)
        .resolve()
        .parents[3]
        .joinpath("schemas", "finding.schema.json")
        .read_text()
    )
    jsonschema.validate(finding.model_dump(), finding_schema)
