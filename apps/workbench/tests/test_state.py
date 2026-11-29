"""Tests for the InvestigationContext model (apps/workbench/state/investigation.py).

The investigation context is the reusable entity-selection state that travels
with the analyst across the six workbench areas.
"""

from __future__ import annotations

from apps.workbench.state.investigation import (
    ENTITY_TYPES,
    InvestigationContext,
    add_breadcrumb,
    clear_context,
    is_active,
    pop_entity,
    push_entity,
    related_counts,
    set_context,
)


def test_entity_types():
    assert set(ENTITY_TYPES) == {
        "process",
        "file",
        "connection",
        "application",
        "extension",
        "user",
        "persistence",
    }


def test_investigation_context_defaults():
    ctx = InvestigationContext()
    assert ctx.active is False
    assert ctx.entity_type is None
    assert ctx.entity_id is None
    assert ctx.entity_name is None
    assert ctx.entity_data == {}
    assert ctx.related_files == []
    assert ctx.breadcrumb == []


def test_set_context_marks_active():
    ctx = InvestigationContext()
    set_context(
        ctx,
        entity_type="process",
        entity_id="pid-123",
        entity_name="syslogd",
        entity_data={"foo": "bar"},
    )
    assert is_active(ctx)
    assert ctx.entity_type == "process"
    assert ctx.entity_id == "pid-123"
    assert ctx.entity_name == "syslogd"
    assert ctx.entity_data == {"foo": "bar"}


def test_clear_context_resets_everything():
    ctx = InvestigationContext()
    set_context(ctx, entity_type="process", entity_id="pid-123")
    add_breadcrumb(ctx, {"entity_type": "finding", "entity_id": "f1"})
    clear_context(ctx)
    assert not is_active(ctx)
    assert ctx.entity_type is None
    assert ctx.breadcrumb == []


def test_add_breadcrumb_records_path():
    ctx = InvestigationContext()
    set_context(ctx, entity_type="process", entity_id="pid-123")
    add_breadcrumb(ctx, {"entity_type": "finding", "entity_id": "f1", "entity_name": "Suspicious"})
    assert len(ctx.breadcrumb) == 1
    assert ctx.breadcrumb[0]["entity_type"] == "finding"
    assert ctx.breadcrumb[0]["entity_id"] == "f1"


def test_push_entity_pushes_previous_onto_breadcrumb():
    ctx = InvestigationContext()
    set_context(ctx, entity_type="finding", entity_id="f1", entity_name="Suspicious process")
    push_entity(ctx, {"entity_type": "process", "entity_id": "pid-123", "entity_name": "syslogd"})
    # The previous entity is on the breadcrumb; the new one is active.
    assert ctx.breadcrumb == [
        {"entity_type": "finding", "entity_id": "f1", "entity_name": "Suspicious process"}
    ]
    assert ctx.entity_type == "process"
    assert ctx.entity_id == "pid-123"


def test_pop_entity_returns_to_previous():
    ctx = InvestigationContext()
    set_context(ctx, entity_type="finding", entity_id="f1")
    push_entity(ctx, {"entity_type": "process", "entity_id": "pid-123"})
    assert ctx.entity_id == "pid-123"
    assert pop_entity(ctx) is True
    assert ctx.entity_id == "f1"
    assert ctx.breadcrumb == []


def test_pop_entity_empty_clears_investigation():
    ctx = InvestigationContext()
    assert pop_entity(ctx) is False
    assert not is_active(ctx)


def test_related_counts():
    ctx = InvestigationContext()
    ctx.related_files = ["a", "b"]
    ctx.related_findings = ["f1"]
    counts = related_counts(ctx)
    assert counts["files"] == 2
    assert counts["findings"] == 1
    assert counts["evidence"] == 0


__all__ = [
    "test_entity_types",
    "test_investigation_context_defaults",
    "test_pop_entity_empty_clears_investigation",
    "test_pop_entity_returns_to_previous",
    "test_push_entity_pushes_previous_onto_breadcrumb",
    "test_related_counts",
    "test_set_context_marks_active",
    "test_clear_context_resets_everything",
    "test_add_breadcrumb_records_path",
]
