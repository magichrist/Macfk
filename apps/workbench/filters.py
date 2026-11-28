"""Reusable filtering, sorting, and search helpers shared by workbench screens.

These functions operate on plain Python data (dicts / model instances) and are
intentionally independent of Textual so they can be unit-tested with synthetic
view models. Each function is pure: it returns a new list and never mutates its
inputs.

Severity ordering (highest first) and confidence ordering (highest first) are
defined here so all screens rank consistently.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any, TypeVar

from core.contracts.enums import Severity

T = TypeVar("T")

SEVERITY_ORDER = {
    Severity.CRITICAL.value: 5,
    Severity.HIGH.value: 4,
    Severity.MEDIUM.value: 3,
    Severity.LOW.value: 2,
    Severity.INFO.value: 1,
}

CONFIDENCE_ORDER = {
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}


# A case-insensitive substring match on any of the given text fields.
def filter_search[T](
    items: Iterable[T],
    search: str | None,
    text_fields: Callable[[T], list[str]],
) -> list[T]:
    """Return items matching ``search`` (case-insensitive substring)."""

    if not search:
        return list(items)
    needle = search.lower()
    return [item for item in items if needle in " ".join(text_fields(item)).lower()]


def filter_enum[T](
    items: Iterable[T],
    value: str | None,
    field_getter: Callable[[T], str],
) -> list[T]:
    """Return items whose enum field equals ``value`` (case-insensitive)."""

    if value is None or value == "":
        return list(items)
    needle = value.lower()
    return [item for item in items if str(field_getter(item)).lower() == needle]


def filter_contains[T](
    items: Iterable[T],
    value: str | None,
    field_getter: Callable[[T], str],
) -> list[T]:
    """Return items whose field contains ``value`` (case-insensitive substring)."""

    if not value:
        return list(items)
    needle = value.lower()
    return [item for item in items if needle in str(field_getter(item)).lower()]


def filter_time_range(
    items: Iterable[dict[str, Any]],
    time_from: str | None,
    time_to: str | None,
    timestamp_field: str = "timestamp",
) -> list[dict[str, Any]]:
    """Return items whose ISO timestamp falls within ``[time_from, time_to]``."""

    result = list(items)
    if time_from:
        result = [
            item for item in result if str(item.get(timestamp_field, "")) >= time_from
        ]
    if time_to:
        result = [
            item for item in result if str(item.get(timestamp_field, "")) <= time_to
        ]
    return result


def sort_items[T](
    items: Iterable[T],
    sort_field: str | None,
    reverse: bool = False,
    key_getter: Callable[[T, str], Any] | None = None,
) -> list[T]:
    """Sort items by ``sort_field`` using ``key_getter(item, field)`` when given."""

    ordered = list(items)
    if not sort_field:
        return ordered

    def key(item: T) -> Any:
        if key_getter is not None:
            return key_getter(item, sort_field)
        # Default: attribute or item access, with severity-aware ordering.
        value = getattr(item, sort_field, None)
        if value is None:
            value = item.get(sort_field) if isinstance(item, dict) else None
        if isinstance(value, str):
            return SEVERITY_ORDER.get(value, CONFIDENCE_ORDER.get(value, 0))
        return value

    return sorted(ordered, key=key, reverse=reverse)


def severity_sort_key(item: Any, field: str = "severity") -> Any:
    """Key function sorting a finding-like object by severity (highest first)."""

    value = getattr(item, field, None)
    if value is None and isinstance(item, dict):
        value = item.get(field)
    text = str(getattr(value, "value", value)).upper()
    return SEVERITY_ORDER.get(text, 0)


def confidence_sort_key(item: Any, field: str = "confidence") -> Any:
    """Key function sorting a finding-like object by confidence (highest first)."""

    value = getattr(item, field, None)
    if value is None and isinstance(item, dict):
        value = item.get(field)
    text = str(getattr(value, "value", value)).upper()
    return CONFIDENCE_ORDER.get(text, 0)


def compose_filters(
    items: Iterable[Any],
    *,
    search: str | None = None,
    search_fields: Callable[[Any], list[str]] | None = None,
    severity: str | None = None,
    status: str | None = None,
    module: str | None = None,
    source: str | None = None,
    time_from: str | None = None,
    time_to: str | None = None,
) -> list[Any]:
    """Convenience: apply the common finding/timeline filter chain in order."""

    result = list(items)
    if search and search_fields:
        result = filter_search(result, search, search_fields)
    if severity:
        result = filter_enum(
            result,
            severity,
            lambda i: str(
                getattr(i, "severity", i.get("severity") if isinstance(i, dict) else "")
            ),
        )
    if status:
        result = filter_enum(
            result,
            status,
            lambda i: str(
                getattr(i, "status", i.get("status") if isinstance(i, dict) else "")
            ),
        )
    if module:
        result = filter_contains(
            result,
            module,
            lambda i: str(
                getattr(
                    i, "module_id", i.get("module_id") if isinstance(i, dict) else ""
                )
            ),
        )
    if source:
        result = filter_contains(
            result,
            source,
            lambda i: str(
                getattr(i, "source", i.get("source") if isinstance(i, dict) else "")
            ),
        )
    if time_from or time_to:
        result = filter_time_range(result, time_from, time_to)
    return result


__all__ = [
    "CONFIDENCE_ORDER",
    "SEVERITY_ORDER",
    "compose_filters",
    "confidence_sort_key",
    "filter_contains",
    "filter_enum",
    "filter_search",
    "filter_time_range",
    "severity_sort_key",
    "sort_items",
]
