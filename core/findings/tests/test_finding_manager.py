"""Tests for the Finding Manager (T-01-07).

Synthetic fixtures only; nothing depends on the developer's live Mac.
"""

import jsonschema

from core.contracts import Finding
from core.contracts.enums import Confidence, Severity
from core.findings.finding_manager import FindingManager


def _record(mgr: FindingManager, **overrides) -> Finding:
    data = {
        "rule_id": "MAC-EXAMPLE-001",
        "module_id": "example_mod",
        "object_identifier": "/tmp/evil.app",
        "title": "Example detection",
        "description": "Something was observed",
        "severity": Severity.MEDIUM,
        "confidence": Confidence.MEDIUM,
    }
    data.update(overrides)
    return mgr.record(**data)


def test_record_creates_schema_valid_finding() -> None:
    mgr = FindingManager()
    finding = _record(mgr)
    assert isinstance(finding, Finding)
    jsonschema.validate(finding.model_dump(), _finding_schema())
    assert finding.status == "new"
    assert finding.first_seen == finding.last_seen
    assert finding.severity == Severity.MEDIUM
    assert finding.confidence == Confidence.MEDIUM


def test_same_rule_and_object_dedupes_and_refreshes_last_seen() -> None:
    mgr = FindingManager()
    first = _record(mgr)
    second = _record(mgr, description="re-detected")
    assert second.finding_id == first.finding_id
    assert second.first_seen == first.first_seen
    assert second.last_seen != first.last_seen
    assert second.last_seen > first.last_seen
    # Only one finding exists despite two records.
    assert len(mgr.list()) == 1


def test_different_object_creates_new_finding() -> None:
    mgr = FindingManager()
    _record(mgr, object_identifier="/tmp/one.app")
    _record(mgr, object_identifier="/tmp/two.app")
    assert len(mgr.list()) == 2


def test_different_rule_creates_new_finding_for_same_object() -> None:
    mgr = FindingManager()
    _record(mgr, rule_id="MAC-RULE-A")
    _record(mgr, rule_id="MAC-RULE-B", object_identifier="/tmp/shared.app")
    _record(mgr, rule_id="MAC-RULE-B", object_identifier="/tmp/shared.app")
    assert len(mgr.list()) == 2


def test_severity_and_confidence_are_separate_dimensions() -> None:
    mgr = FindingManager()
    finding = _record(mgr, severity=Severity.CRITICAL, confidence=Confidence.LOW)
    assert finding.severity == Severity.CRITICAL
    assert finding.confidence == Confidence.LOW


def test_analyst_status_survives_redetection() -> None:
    mgr = FindingManager()
    finding = _record(mgr)
    assert mgr.update_status(finding.finding_id, "triaged")
    refreshed = _record(mgr, description="seen again")
    assert refreshed.finding_id == finding.finding_id
    assert refreshed.status == "triaged"


def test_suppression_marks_finding_suppressed() -> None:
    mgr = FindingManager()
    mgr.add_suppression("MAC-EXAMPLE-001", reason="approved testing")
    finding = _record(mgr)
    assert finding.status == "suppressed"
    assert mgr.is_suppressed("MAC-EXAMPLE-001", "/tmp/evil.app")


def test_suppression_applies_to_all_objects_when_object_omitted() -> None:
    mgr = FindingManager()
    mgr.add_suppression("MAC-EXAMPLE-001")
    assert (
        mgr.record(
            rule_id="MAC-EXAMPLE-001",
            module_id="m",
            object_identifier="/tmp/a.app",
            title="t",
            description="d",
        ).status
        == "suppressed"
    )
    assert (
        mgr.record(
            rule_id="MAC-EXAMPLE-001",
            module_id="m",
            object_identifier="/tmp/b.app",
            title="t",
            description="d",
        ).status
        == "suppressed"
    )
    # A different rule is not suppressed.
    assert (
        mgr.record(
            rule_id="MAC-OTHER-001",
            module_id="m",
            object_identifier="/tmp/a.app",
            title="t",
            description="d",
        ).status
        == "new"
    )


def test_unsupported_status_rejected() -> None:
    mgr = FindingManager()
    try:
        mgr.update_status(_record(mgr).finding_id, "not_a_status")
    except ValueError:
        pass
    else:
        raise AssertionError("invalid status should raise ValueError")


def test_notes_and_links() -> None:
    mgr = FindingManager()
    a = _record(mgr)
    b = _record(mgr, rule_id="MAC-EXAMPLE-002", object_identifier="/tmp/related.app")
    assert mgr.add_note(a.finding_id, "analyst note one")
    assert mgr.add_note(a.finding_id, "analyst note two")
    assert mgr.notes(a.finding_id) == ["analyst note one", "analyst note two"]
    assert mgr.notes("no-such-finding") == []
    assert mgr.link(a.finding_id, b.finding_id)
    related_ids = {f.finding_id for f in mgr.related_findings(a.finding_id)}
    assert related_ids == {b.finding_id}
    # The link is two-way.
    assert a.finding_id in {f.finding_id for f in mgr.related_findings(b.finding_id)}
    assert not mgr.link(a.finding_id, "no-such-finding")


def test_get_and_list_filters() -> None:
    mgr = FindingManager()
    _record(mgr, severity=Severity.HIGH, object_identifier="/tmp/a.app")
    _record(
        mgr, severity=Severity.LOW, status="resolved", object_identifier="/tmp/b.app"
    )
    assert len(mgr.list()) == 2
    assert len(mgr.list(severity=Severity.HIGH)) == 1
    assert len(mgr.list(status="resolved")) == 1
    assert mgr.get("no-such-finding") is None


def _finding_schema() -> dict:
    import json
    from pathlib import Path

    return json.loads(
        Path(__file__)
        .resolve()
        .parents[3]
        .joinpath("schemas", "finding.schema.json")
        .read_text()
    )
