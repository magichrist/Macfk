"""Integration tests for the scheduling-auditor building block wired into PersistenceHunter.

Exercises modules/persistence_hunter/module.py's invocation of
scripts/scheduling_auditor.py (load_rule / collect_entries / evaluate) as part of
the module run. All scheduling state is synthetic; nothing is read from or written
to the host.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

# Make the agent-00 owned scheduling-auditor module importable (scripts/ is not a
# package). Same convention as scripts/tests/test_scheduling_auditor.py.
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))

from persistence_hunter.module import create_module
from scheduling_auditor import SchedulingEntry, load_rule

from core.contracts import ModuleResult
from core.contracts.enums import Severity


def _run(coro):
    return asyncio.run(coro)


def _empty_outcome():
    async def _collect(context, options):
        class O:
            items = []
            cron = []
            at_jobs = []
            gaps = []
            errors = []

        return O()

    return _collect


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


def _install(module, monkeypatch, entries):
    monkeypatch.setattr("persistence_hunter.module.collect", _empty_outcome())
    monkeypatch.setattr(
        "persistence_hunter.module.normalize_outcome",
        lambda outcome, module_id, module_version: ([], []),
    )

    class FakeDetections:
        available = True
        load_error = None
        rejected_rules = []

        def evaluate_many(self, observations):
            return []

    monkeypatch.setattr(
        "persistence_hunter.module.PersistenceDetections",
        lambda *a, **k: FakeDetections(),
    )
    monkeypatch.setattr("persistence_hunter.module.collect_entries", lambda: entries)


def test_scheduling_auditor_rule_loads_and_validates():
    """The rule wired into the module loads and validates against the frozen schema."""
    rule = load_rule()
    assert rule["id"] == "MAC-PERSIST-SCHED-001"
    assert rule["scope"]["module"] == "persistence_hunter"
    assert rule["severity"] == "HIGH"
    assert "conditions" in rule
    assert "explanation" in rule


def test_scheduling_auditor_flags_temp_executable(monkeypatch):
    """A launchd job launching an executable from /tmp yields a HIGH finding."""
    module = create_module()
    entries = [
        _entry(
            label="com.evil.job",
            executable_path="/tmp/.hidden/evil",
            plist_path="/Library/LaunchDaemons/com.evil.job.plist",
        ),
        _entry(label="com.good.job", executable_path="/usr/libexec/good"),
    ]
    _install(module, monkeypatch, entries)

    result = _run(
        module.run(
            {"module_id": "persistence_hunter", "module_version": "1.0.0"},
            {},
        )
    )

    assert isinstance(result, ModuleResult)
    sched = [f for f in result.findings if f.rule_id == "MAC-PERSIST-SCHED-001"]
    assert len(sched) == 1
    assert sched[0].module_id == "persistence_hunter"
    assert sched[0].severity == Severity.HIGH
    assert sched[0].status == "new"


def test_scheduling_auditor_flags_world_writable_plist(monkeypatch):
    """A world-writable launchd plist yields a finding even with a good executable."""
    module = create_module()
    entries = [
        _entry(
            label="com.writable.job",
            executable_path="/Library/HelperTool",
            world_writable=True,
        )
    ]
    _install(module, monkeypatch, entries)

    result = _run(module.run({}, {}))

    sched = [f for f in result.findings if f.rule_id == "MAC-PERSIST-SCHED-001"]
    assert len(sched) == 1


def test_scheduling_auditor_flags_cron_temp_executable(monkeypatch):
    """A cron entry launching an executable from /tmp yields a finding."""
    module = create_module()
    entries = [
        _entry(source="cron", label="/etc/cron.d/evil", executable_path="/tmp/cronjob")
    ]
    _install(module, monkeypatch, entries)

    result = _run(module.run({}, {}))

    sched = [f for f in result.findings if f.rule_id == "MAC-PERSIST-SCHED-001"]
    assert len(sched) == 1


def test_scheduling_auditor_apple_signed_root_launchdaemon_no_findings(monkeypatch):
    """False-positive regression: Apple-signed root-owned LaunchDaemon is silent."""
    module = create_module()
    entries = [
        _entry(
            source="launchd",
            label="com.apple.sysd",
            executable_path="/usr/libexec/sysd",
            plist_path="/System/Library/LaunchDaemons/com.apple.sysd.plist",
            world_writable=False,
            enabled=True,
        )
    ]
    _install(module, monkeypatch, entries)

    result = _run(module.run({}, {}))

    assert isinstance(result, ModuleResult)
    sched = [f for f in result.findings if f.rule_id == "MAC-PERSIST-SCHED-001"]
    assert sched == []


def test_scheduling_auditor_benign_entries_no_findings(monkeypatch):
    """Benign launchd and cron entries yield no scheduling-auditor findings."""
    module = create_module()
    entries = [
        _entry(label="com.good.job", executable_path="/usr/libexec/good"),
        _entry(
            source="cron",
            label="/etc/cron.daily/periodic",
            executable_path="/usr/sbin/periodic",
        ),
    ]
    _install(module, monkeypatch, entries)

    result = _run(module.run({}, {}))

    assert isinstance(result, ModuleResult)
    assert [f for f in result.findings if f.rule_id == "MAC-PERSIST-SCHED-001"] == []


def test_scheduling_auditor_disabled_no_findings(monkeypatch):
    """With detection disabled, the scheduling auditor is not invoked."""
    module = create_module()
    entries = [_entry(label="com.evil.job", executable_path="/tmp/.hidden/evil")]
    _install(module, monkeypatch, entries)

    result = _run(module.run({}, {"detection": {"enabled": False}}))

    assert isinstance(result, ModuleResult)
    assert [f for f in result.findings if f.rule_id == "MAC-PERSIST-SCHED-001"] == []
