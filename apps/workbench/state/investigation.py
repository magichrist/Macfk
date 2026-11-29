"""Investigation context model for the MacSOC workbench.

A reusable investigation context that persists as the analyst navigates between
related entities (process, file, connection, application, extension, user,
persistence item). The context travels with the analyst across the six workbench
areas, so drilling from a finding into a related process (and back again) never
loses the thread of the investigation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Entity types the investigation context can track.
ENTITY_TYPES = (
    "process",
    "file",
    "connection",
    "application",
    "extension",
    "user",
    "persistence",
)


@dataclass
class InvestigationContext:
    """Reusable investigation context carried by :class:`AppState`.

    The analyst can navigate from a finding -> related process -> related
    persistence item -> related network connection, and the context follows
    them. A breadcrumb records the path so "back" returns to the previous
    entity, and "clear investigation" resets everything.
    """

    active: bool = False
    entity_type: str | None = None  # process, file, connection, application, extension, user, persistence
    entity_id: str | None = None
    entity_name: str | None = None
    entity_data: dict = field(default_factory=dict)
    related_files: list = field(default_factory=list)
    related_network: list = field(default_factory=list)
    related_persistence: list = field(default_factory=list)
    related_users: list = field(default_factory=list)
    related_events: list = field(default_factory=list)
    related_findings: list = field(default_factory=list)
    evidence_references: list = field(default_factory=list)
    breadcrumb: list = field(default_factory=list)  # path of entities navigated


def is_active(context: InvestigationContext) -> bool:
    """Return ``True`` when an investigation is currently in progress."""
    return bool(context is not None and context.active)


def clear_context(context: InvestigationContext) -> None:
    """Reset every context field to its default (empty investigation)."""
    context.active = False
    context.entity_type = None
    context.entity_id = None
    context.entity_name = None
    context.entity_data = {}
    context.related_files = []
    context.related_network = []
    context.related_persistence = []
    context.related_users = []
    context.related_events = []
    context.related_findings = []
    context.evidence_references = []
    context.breadcrumb = []


def set_context(
    context: InvestigationContext,
    *,
    entity_type: str,
    entity_id: str,
    entity_name: str | None = None,
    entity_data: dict | None = None,
    breadcrumb: list | None = None,
) -> InvestigationContext:
    """Select an entity as the subject of the current investigation.

    Returns the (mutated) context for convenience.
    """
    context.active = True
    context.entity_type = entity_type
    context.entity_id = entity_id
    context.entity_name = entity_name
    context.entity_data = dict(entity_data or {})
    if breadcrumb is not None:
        context.breadcrumb = list(breadcrumb)
    return context


def add_breadcrumb(context: InvestigationContext, entry: dict[str, Any]) -> None:
    """Append an entity step to the investigation breadcrumb path."""
    context.breadcrumb.append(dict(entry))


def push_entity(context: InvestigationContext, entry: dict[str, Any]) -> None:
    """Push the current entity onto the breadcrumb and select a new one.

    The previously selected entity (if any) is recorded in the breadcrumb so the
    analyst can pop back to it later.
    """
    if context.active and (
        context.entity_type or context.entity_id or context.entity_name
    ):
        add_breadcrumb(
            context,
            {
                "entity_type": context.entity_type,
                "entity_id": context.entity_id,
                "entity_name": context.entity_name,
            },
        )
    set_context(
        context,
        entity_type=entry.get("entity_type"),
        entity_id=entry.get("entity_id"),
        entity_name=entry.get("entity_name"),
        entity_data=entry.get("entity_data") or {},
        breadcrumb=list(context.breadcrumb),
    )


def pop_entity(context: InvestigationContext) -> bool:
    """Pop the last breadcrumb step and re-select it as the active entity.

    Returns ``True`` when an entity was restored. When the breadcrumb is empty
    the investigation is cleared and ``False`` is returned.
    """
    if not context.breadcrumb:
        clear_context(context)
        return False
    previous = context.breadcrumb.pop()
    set_context(
        context,
        entity_type=previous.get("entity_type"),
        entity_id=previous.get("entity_id"),
        entity_name=previous.get("entity_name"),
        breadcrumb=list(context.breadcrumb),
    )
    return True


def related_counts(context: InvestigationContext) -> dict[str, int]:
    """Return a count of each related-entity collection (useful for UI badges)."""
    return {
        "files": len(context.related_files),
        "network": len(context.related_network),
        "persistence": len(context.related_persistence),
        "users": len(context.related_users),
        "events": len(context.related_events),
        "findings": len(context.related_findings),
        "evidence": len(context.evidence_references),
    }


__all__ = [
    "ENTITY_TYPES",
    "InvestigationContext",
    "add_breadcrumb",
    "clear_context",
    "is_active",
    "pop_entity",
    "push_entity",
    "related_counts",
    "set_context",
]
