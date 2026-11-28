"""Tests for the DataGuard module entry point (agent-08, T-08-04 / T-08-05).

Covers: ``run()`` over synthetic event streams, observation/finding output,
monitor lifecycle options, unparseable events, empty input gaps, and module
metadata. Findings are hypotheses ("suspicious behavior"), never confirmed
ransomware or exfiltration.
"""

from __future__ import annotations

import asyncio

from core.contracts import ModuleResult
from core.contracts.enums import ModuleStatus
from modules.data_guard.module import MODULE_ID, MODULE_VERSION, DataGuard

from .conftest import make_event, make_events

CONFIRMED_TERMS = ("confirmed ransomware", "confirmed exfiltration")


def run(coro):
    return asyncio.run(coro)


def _assert_no_confirmed_wording(result):
    for finding in result.findings:
        text = f"{finding.title} {finding.description}".lower()
        for term in CONFIRMED_TERMS:
            assert term not in text


def test_module_run_analyzes_synthetic_events():
    events = [make_event(event_id=f"ev-{i}") for i in range(10)]
    module = DataGuard()
    result = run(
        module.run(
            {"module_id": MODULE_ID, "module_version": MODULE_VERSION},
            {"events": [event.__dict__ for event in events], "window_seconds": 60},
        )
    )
    assert isinstance(result, ModuleResult)
    assert result.module_id == MODULE_ID
    assert result.module_version == MODULE_VERSION
    assert result.status in (ModuleStatus.SUCCESS, ModuleStatus.PARTIAL)
    raw = [o for o in result.observations if o.object_type == "file_event"]
    # The module records raw observations and the detector re-emits them via
    # collect_all, so every input event id is present at least once.
    raw_ids = {o.attributes["event_id"] for o in raw}
    assert raw_ids == {f"ev-{i}" for i in range(10)}
    assert any(
        o.object_type == "process_file_activity_summary" for o in result.observations
    )
    assert result.statistics["events_analyzed"] == 10


def test_module_run_produces_suspicious_behavior_findings():
    # 72 rapid modifications from an unauthorized process -> ransomware-like
    # behavior finding, worded as a hypothesis.
    events = [event.__dict__ for event in make_events(72, event_type="file_modified")]
    module = DataGuard()
    result = run(
        module.run(
            {"module_id": MODULE_ID, "module_version": MODULE_VERSION},
            {"events": events},
        )
    )
    assert result.findings
    assert all(f.severity.value == "HIGH" for f in result.findings)
    _assert_no_confirmed_wording(result)


def test_module_run_benign_bulk_copy_no_findings():
    events = [
        event.__dict__
        for event in make_events(
            72, event_type="file_modified", name="cp", path="/bin/cp"
        )
    ]
    module = DataGuard()
    result = run(
        module.run(
            {"module_id": MODULE_ID, "module_version": MODULE_VERSION},
            {"events": events},
        )
    )
    assert result.findings == [], (
        f"unexpected findings: {[f.rule_id for f in result.findings]}"
    )


def test_monitor_lifecycle_options():
    module = DataGuard()

    async def scenario():
        started = await module.run(
            {"module_id": MODULE_ID, "module_version": MODULE_VERSION},
            {"monitor": "start"},
        )
        assert any(
            obs.attributes.get("status") == "started" for obs in started.observations
        )
        assert module._monitor.is_running
        stopped = await module.run(
            {"module_id": MODULE_ID, "module_version": MODULE_VERSION},
            {"monitor": "stop"},
        )
        assert any(
            obs.attributes.get("status") == "stopped" for obs in stopped.observations
        )
        assert not module._monitor.is_running

    run(scenario())


def test_ingest_into_monitor_option():
    module = DataGuard()
    events = [make_event(event_id="ev-1").__dict__]

    async def scenario():
        await module.run(
            {"module_id": MODULE_ID, "module_version": MODULE_VERSION},
            {"monitor": "start"},
        )
        result = await module.run(
            {"module_id": MODULE_ID, "module_version": MODULE_VERSION},
            {"events": events, "ingest_into_monitor": True},
        )
        await module.run(
            {"module_id": MODULE_ID, "module_version": MODULE_VERSION},
            {"monitor": "stop"},
        )
        return result

    result = run(scenario())
    assert module._monitor.stats()["ingested"] == 1
    assert result.statistics["events_analyzed"] == 1


def test_unparseable_event_is_recorded_and_analysis_continues():
    module = DataGuard()
    result = run(
        module.run(
            {"module_id": MODULE_ID, "module_version": MODULE_VERSION},
            {
                "events": [{"event_id": "ev-1"}]
            },  # missing process/file handled gracefully
        )
    )
    # The event parses with defaults; analysis continues without error.
    assert result.statistics["events_analyzed"] >= 1


def test_no_events_records_a_collection_gap():
    module = DataGuard()
    result = run(
        module.run(
            {"module_id": MODULE_ID, "module_version": MODULE_VERSION},
            {},
        )
    )
    assert result.collection_gaps
    assert any("no file events" in gap.reason for gap in result.collection_gaps)


def test_describe_is_read_only_behavioral():
    module = DataGuard()
    info = module.describe()
    assert info["id"] == MODULE_ID
    assert info["version"] == MODULE_VERSION
    assert info["read_only"] is True
    assert "outputs" in info and "finding" in info["outputs"]
    stance = str(info).lower()
    assert "never confirmed" in stance and "suspicious-behavior" in stance
