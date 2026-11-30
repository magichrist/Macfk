"""Tests for BrowserHunter declarative detection rules.

Loads the shipped rules under ``rules/browser/`` through the shared detection
engine and asserts that each rule validates, fires on its regression fixture,
and does not fire on unrelated browser observations. Synthetic fixtures only.
"""

from __future__ import annotations

import json
from pathlib import Path

from core.contracts import Observation
from core.detection.engine import DetectionEngine
from modules.browser_hunter.detections import DetectionRunner

RULES_DIR = Path(__file__).resolve().parents[3] / "rules" / "browser"
FIXTURES_DIR = Path(__file__).parent / "fixtures"

EXPECTED = {
    "native_messaging_host_observation.json": "MAC-BROWSER-NATIVE-MESSAGING-001",
    "extension_broad_access_observation.json": "MAC-BROWSER-EXTENSION-BROAD-ACCESS-001",
    "browser_persistence_observation.json": "MAC-BROWSER-PERSISTENCE-001",
}


def _obs_from_fixture(name: str) -> Observation:
    return Observation(**json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8")))


def test_rules_load_and_validate() -> None:
    engine = DetectionEngine(RULES_DIR, strict=True)
    assert len(engine.rejected) == 0, engine.rejected
    for rule_id in EXPECTED.values():
        assert rule_id in engine._rules
    assert len(engine.candidate_rules("browser_hunter")) == len(EXPECTED)


def test_every_rule_fires_on_its_fixture() -> None:
    engine = DetectionEngine(RULES_DIR, strict=True)
    for fixture, rule_id in EXPECTED.items():
        findings = engine.evaluate(_obs_from_fixture(fixture))
        assert any(f.rule_id == rule_id for f in findings), fixture


def test_every_rule_declares_fixtures() -> None:
    engine = DetectionEngine(RULES_DIR, strict=True)
    for rule_id, rule in engine._rules.items():
        tests = rule.get("tests") or []
        assert tests, f"rule {rule_id} declares no fixtures"
        for test in tests:
            assert Path(test).is_file(), f"missing fixture {test}"


def test_runner_has_no_missing_rules_warning() -> None:
    findings, warnings = DetectionRunner().run(
        [_obs_from_fixture("browser_persistence_observation.json")]
    )
    assert not any("not defined" in w for w in warnings)
    assert any(f.rule_id == "MAC-BROWSER-PERSISTENCE-001" for f in findings)


def test_plain_browser_observation_is_not_flagged() -> None:
    engine = DetectionEngine(RULES_DIR, strict=True)
    obs = Observation(
        observation_id="obs-browser",
        module_id="browser_hunter",
        source="browser_hunter",
        timestamp="2026-01-01T00:00:00+00:00",
        object_type="browser",
        object_identifier="/Applications/Safari.app",
        attributes={"category": "safari", "version": "1.0"},
        evidence_reference="browser_hunter:browser:Safari.app",
    )
    assert engine.evaluate(obs) == []
