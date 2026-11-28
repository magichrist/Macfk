"""Correlation rules (T-07-07).

Each chain fires only when every contributing observation exists on a synthetic
case. Correlation patterns are investigation leads, never automatic proof.
"""

from __future__ import annotations

from core.contracts import Observation
from core.contracts.enums import Severity
from core.threat_intel.correlation import CorrelationEngine


def _obs(
    observation_id: str, object_type: str, attributes: dict | None = None
) -> Observation:
    return Observation(
        observation_id=observation_id,
        module_id="test",
        source="test",
        timestamp="2026-01-01T00:00:00+00:00",
        object_type=object_type,
        object_identifier=observation_id,
        attributes=attributes or {},
    )


def _fired(engine: CorrelationEngine, observations: list[Observation]) -> list[str]:
    return [f.rule_id for f in engine.evaluate(observations)]


def test_engine_loads_all_four_correlation_rules():
    engine = CorrelationEngine()
    ids = {rule["id"] for rule in engine.candidate_rules()}
    assert ids == {
        "MAC-CORR-001",
        "MAC-CORR-002",
        "MAC-CORR-003",
        "MAC-CORR-004",
    }


def test_no_observations_no_findings():
    engine = CorrelationEngine()
    assert engine.evaluate([]) == []


# ------------------------------------------------------------------ MAC-CORR-001 suspicious persistence


def test_suspicious_persistence_chain_fires_when_all_present():
    engine = CorrelationEngine()
    obs = [
        _obs("exec", "executable", {}),
        _obs("sig", "signature", {"signature": "unsigned"}),
        _obs("persist", "persistence", {}),
        _obs("exec2", "process_execution", {}),
    ]
    assert _fired(engine, obs) == ["MAC-CORR-001"]


def test_suspicious_persistence_chain_does_not_fire_when_missing_one():
    engine = CorrelationEngine()
    base = [
        _obs("exec", "executable", {}),
        _obs("sig", "signature", {"signature": "unsigned"}),
        _obs("persist", "persistence", {}),
        _obs("exec2", "process_execution", {}),
    ]
    for index in range(len(base)):
        subset = base[:index] + base[index + 1 :]
        assert "MAC-CORR-001" not in _fired(engine, subset)


# ------------------------------------------------------------------ MAC-CORR-002 possible spyware


def test_possible_spyware_chain_fires_when_all_present():
    engine = CorrelationEngine()
    obs = [
        _obs("proc", "process", {"unusual": True}),
        _obs("perm", "permission", {"permission": "screen_recording"}),
        _obs("net", "network_connection", {"direction": "outbound"}),
    ]
    assert _fired(engine, obs) == ["MAC-CORR-002"]


def test_possible_spyware_chain_accessibility_permission():
    engine = CorrelationEngine()
    obs = [
        _obs("proc", "process", {"unusual": True}),
        _obs("perm", "permission", {"permission": "accessibility"}),
        _obs("net", "network_connection", {"direction": "outbound"}),
    ]
    assert _fired(engine, obs) == ["MAC-CORR-002"]


def test_possible_spyware_chain_does_not_fire_when_missing_one():
    engine = CorrelationEngine()
    base = [
        _obs("proc", "process", {"unusual": True}),
        _obs("perm", "permission", {"permission": "screen_recording"}),
        _obs("net", "network_connection", {"direction": "outbound"}),
    ]
    for index in range(len(base)):
        subset = base[:index] + base[index + 1 :]
        assert "MAC-CORR-002" not in _fired(engine, subset)


# ------------------------------------------------------------------ MAC-CORR-003 possible ransomware


def test_possible_ransomware_chain_fires_when_all_present():
    engine = CorrelationEngine()
    obs = [
        _obs("fa1", "file_activity", {"change_rate": 150, "mass_rename": True}),
        _obs("exec", "executable", {"unexpected": True}),
        _obs("backup", "backup_interference", {}),
    ]
    fired = _fired(engine, obs)
    assert "MAC-CORR-003" in fired


def test_possible_ransomware_chain_low_change_rate_does_not_fire():
    engine = CorrelationEngine()
    obs = [
        _obs("fa1", "file_activity", {"change_rate": 10, "mass_rename": True}),
        _obs("exec", "executable", {"unexpected": True}),
        _obs("backup", "backup_interference", {}),
    ]
    assert "MAC-CORR-003" not in _fired(engine, obs)


# ------------------------------------------------------------------ MAC-CORR-004 suspicious remote access


def test_suspicious_remote_access_chain_fires_when_all_present():
    engine = CorrelationEngine()
    obs = [
        _obs("setting", "system_setting", {"setting": "remote_login", "enabled": True}),
        _obs("sshkey", "ssh_key", {"unexpected": True}),
        _obs("acct", "account", {"administrator": True, "new": True}),
        _obs("login", "login_event", {"successful": True, "unusual": True}),
    ]
    assert _fired(engine, obs) == ["MAC-CORR-004"]


def test_suspicious_remote_access_chain_does_not_fire_when_missing_one():
    engine = CorrelationEngine()
    base = [
        _obs("setting", "system_setting", {"setting": "remote_login", "enabled": True}),
        _obs("sshkey", "ssh_key", {"unexpected": True}),
        _obs("acct", "account", {"administrator": True, "new": True}),
        _obs("login", "login_event", {"successful": True, "unusual": True}),
    ]
    for index in range(len(base)):
        subset = base[:index] + base[index + 1 :]
        assert "MAC-CORR-004" not in _fired(engine, subset)


# ------------------------------------------------------------------ finding shape: investigation lead, not proof


def test_finding_marks_investigation_lead_not_proof():
    engine = CorrelationEngine()
    obs = [
        _obs("exec", "executable", {}),
        _obs("sig", "signature", {"signature": "unsigned"}),
        _obs("persist", "persistence", {}),
        _obs("exec2", "process_execution", {}),
    ]
    findings = engine.evaluate(obs)
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == Severity.HIGH
    assert f.confidence.value == "MEDIUM"
    assert set(f.related_observations) == {"exec", "sig", "persist", "exec2"}
    assert "not automatic proof of compromise" in f.explanation
    assert f.recommended_actions
    assert f.references
