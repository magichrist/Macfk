"""Tests for AppState investigation-context integration (apps/workbench/state/app_state.py)."""

from __future__ import annotations

from apps.workbench.state.app_state import AppState


def test_investigation_field_defaults(state):
    assert state.investigation.active is False
    assert state.investigation.entity_type is None
    assert state.investigation.entity_id is None


def test_set_and_clear_investigation(state):
    state.set_investigation(
        entity_type="process",
        entity_id="pid-123",
        entity_name="syslogd",
        entity_data={"foo": "bar"},
    )
    assert state.investigation.active is True
    assert state.investigation.entity_id == "pid-123"
    assert state.investigation.entity_name == "syslogd"

    state.clear_investigation()
    assert state.investigation.active is False
    assert state.investigation.entity_id is None
    # Legacy selection fields are cleared too.
    assert state.selected_finding_id is None


def test_add_breadcrumb_push_pop_entity(state):
    state.set_investigation(entity_type="finding", entity_id="f1", entity_name="Suspicious")
    state.push_entity({"entity_type": "process", "entity_id": "pid-123", "entity_name": "syslogd"})
    assert state.investigation.entity_id == "pid-123"
    assert len(state.investigation.breadcrumb) == 1
    assert state.pop_entity() is True
    assert state.investigation.entity_id == "f1"
    # Breadcrumb is now empty; a further pop clears and returns False.
    assert state.pop_entity() is False
    assert state.investigation.active is False


def test_snapshot_includes_investigation_counts(state):
    snap = state.snapshot_for_testing()
    assert "investigation_active" in snap
    assert snap["investigation_active"] is False
    assert "related_files" in snap
    assert "related_findings" in snap
    assert "open_findings_count" in snap
    assert isinstance(snap["open_findings_count"], int)

    state.set_investigation(entity_type="process", entity_id="pid-1", entity_name="p1")
    state.investigation.related_files = ["a", "b"]
    state.investigation.evidence_references = ["e1"]
    snap = state.snapshot_for_testing()
    assert snap["investigation_active"] is True
    assert snap["investigation_entity_type"] == "process"
    assert snap["related_files"] == 2
    assert snap["related_evidence"] == 1


__all__ = [
    "test_add_breadcrumb_push_pop_entity",
    "test_investigation_field_defaults",
    "test_set_and_clear_investigation",
    "test_snapshot_includes_investigation_counts",
]
