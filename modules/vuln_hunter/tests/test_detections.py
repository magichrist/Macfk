"""Tests for VulnHunter detection rules (T-07-01 / T-07-02).

Rules are declarative YAML evaluated by the shared detection engine. Synthetic
observations only.
"""

from __future__ import annotations

from core.contracts import Observation
from core.contracts.enums import Confidence, Severity
from core.detection.engine import DetectionEngine
from modules.vuln_hunter.detections import RULES_DIR, VULN_DETECTION_RULES


def _obs(module_id: str = "vuln_hunter", **attributes) -> Observation:
    return Observation(
        observation_id="obs-1",
        module_id=module_id,
        source="vuln_hunter_inventory",
        timestamp="2026-01-01T00:00:00+00:00",
        object_type="application",
        object_identifier="com.example.app",
        attributes=attributes,
    )


def test_rules_load_and_validate_against_schema():
    assert len(VULN_DETECTION_RULES) == 3
    rule_ids = {rule["id"] for rule in VULN_DETECTION_RULES}
    assert rule_ids == {"MAC-VULN-001", "MAC-VULN-002", "MAC-VULN-003"}
    for rule in VULN_DETECTION_RULES:
        assert rule["scope"]["module"] == "vuln_hunter"


def test_engine_loads_vuln_hunter_rules():
    engine = DetectionEngine(RULES_DIR)
    assert "MAC-VULN-001" in engine._rules
    assert "MAC-VULN-002" in engine._rules
    assert "MAC-VULN-003" in engine._rules
    assert engine.rejected == []


def test_unsupported_software_rule_fires():
    engine = DetectionEngine(RULES_DIR)
    obs = _obs(supported=False)
    findings = engine.evaluate(obs)
    assert [f.rule_id for f in findings] == ["MAC-VULN-001"]
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].confidence == Confidence.MEDIUM


def test_supported_software_rule_does_not_fire():
    engine = DetectionEngine(RULES_DIR)
    obs = _obs(supported=True)
    assert engine.evaluate(obs) == []


def test_outdated_software_rule_fires():
    engine = DetectionEngine(RULES_DIR)
    obs = _obs(outdated=True, version="1.0", latest_version="2.0")
    findings = engine.evaluate(obs)
    assert [f.rule_id for f in findings] == ["MAC-VULN-002"]
    assert findings[0].severity == Severity.LOW


def test_not_outdated_rule_does_not_fire():
    engine = DetectionEngine(RULES_DIR)
    obs = _obs(outdated=False)
    assert engine.evaluate(obs) == []


def test_vulnerable_library_rule_fires():
    engine = DetectionEngine(RULES_DIR)
    obs = _obs(
        object_type="library",
        object_identifier="/usr/lib/libvuln.dylib",
        vulnerable=True,
        cve_ids=["CVE-2024-0001"],
    )
    findings = engine.evaluate(obs)
    assert [f.rule_id for f in findings] == ["MAC-VULN-003"]
    assert findings[0].severity == Severity.HIGH


def test_library_not_vulnerable_does_not_fire():
    engine = DetectionEngine(RULES_DIR)
    obs = _obs(object_type="library", vulnerable=False)
    assert engine.evaluate(obs) == []


def test_rules_do_not_leak_into_other_modules():
    engine = DetectionEngine(RULES_DIR)
    obs = _obs(module_id="proc_hunter", supported=False)
    assert engine.evaluate(obs) == []
