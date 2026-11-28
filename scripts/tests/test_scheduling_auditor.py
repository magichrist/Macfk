"""Focused tests for the scheduling-auditor detection module (agent-00 owned).

Exercises only this module: rule loading/schema validation and the
declarative condition evaluator against synthetic entries. Does not depend on
host scheduling state and never writes to the system.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Make the sibling module (scripts/scheduling_auditor.py) importable.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scheduling_auditor import SchedulingEntry, evaluate, load_rule

REPO_ROOT = Path(__file__).resolve().parents[2]
RULE_PATH = REPO_ROOT / "scripts" / "scheduling_auditor_rule.yaml"


def _entry(**overrides):
    base = SchedulingEntry(
        source="launchd",
        label="com.example.benign",
        executable_path="/usr/libexec/benign",
        plist_path="/Library/LaunchDaemons/com.example.benign.plist",
        world_writable=False,
        run_at_load=False,
        enabled=True,
        raw={},
    )
    for key, value in overrides.items():
        setattr(base, key, value)
    return base


def test_load_rule_validates_against_frozen_schema():
    rule = load_rule(RULE_PATH)
    assert rule["id"] == "MAC-PERSIST-SCHED-001"
    assert rule["scope"]["module"] == "persistence_hunter"
    assert rule["severity"] == "HIGH"
    assert "conditions" in rule
    assert "explanation" in rule


def test_evaluate_flags_launchd_executable_under_tmp():
    rule = load_rule(RULE_PATH)
    entry = _entry(source="launchd", executable_path="/tmp/.hidden/evil")
    findings = evaluate(rule, [entry])
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "MAC-PERSIST-SCHED-001"


def test_evaluate_flags_launchd_executable_under_var_folders():
    rule = load_rule(RULE_PATH)
    entry = _entry(executable_path="/private/var/folders/zz/evil")
    findings = evaluate(rule, [entry])
    assert len(findings) == 1


def test_evaluate_flags_world_writable_plist():
    rule = load_rule(RULE_PATH)
    entry = _entry(executable_path="/Library/HelperTool", world_writable=True)
    findings = evaluate(rule, [entry])
    assert len(findings) == 1


def test_evaluate_flags_cron_executable_under_tmp():
    rule = load_rule(RULE_PATH)
    entry = _entry(
        source="cron", label="/etc/cron.d/evil", executable_path="/tmp/cronjob"
    )
    findings = evaluate(rule, [entry])
    assert len(findings) == 1


def test_evaluate_ignores_benign_launchd_job():
    rule = load_rule(RULE_PATH)
    entry = _entry(
        source="launchd", executable_path="/usr/libexec/benign", world_writable=False
    )
    findings = evaluate(rule, [entry])
    assert findings == []


def test_evaluate_ignores_non_temp_cron():
    rule = load_rule(RULE_PATH)
    entry = _entry(source="cron", executable_path="/usr/sbin/periodic")
    findings = evaluate(rule, [entry])
    assert findings == []
