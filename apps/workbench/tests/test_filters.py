"""Tests for T-02-08: Search/filter infrastructure.

Filtering/sorting helpers tested independently with synthetic view models.
"""

from __future__ import annotations

from apps.workbench.filters import (
    compose_filters,
    filter_contains,
    filter_enum,
    filter_search,
    filter_time_range,
    severity_sort_key,
    sort_items,
)


class _Synthetic:
    """Plain synthetic view model (not a core model)."""

    def __init__(self, severity, status, module, source, timestamp, title):
        self.severity = severity
        self.status = status
        self.module_id = module
        self.source = source
        self.timestamp = timestamp
        self.title = title


def test_filter_search_case_insensitive_substring():
    items = [
        _Synthetic("HIGH", "new", "mod_a", "src", "2026-01-01", "Suspicious Process")
    ]
    result = filter_search(items, "suspicious", lambda i: [i.title])
    assert len(result) == 1
    assert filter_search(items, "ZZZ", lambda i: [i.title]) == []
    assert filter_search(items, None, lambda i: [i.title]) == items


def test_filter_enum_exact_match():
    items = [
        _Synthetic("HIGH", "new", "mod_a", "s1", "t1", "a"),
        _Synthetic("LOW", "resolved", "mod_b", "s2", "t2", "b"),
    ]
    assert len(filter_enum(items, "new", lambda i: i.status)) == 1
    assert filter_enum(items, None, lambda i: i.status) == items
    assert filter_enum(items, "", lambda i: i.status) == items


def test_filter_contains_substring():
    items = [_Synthetic("HIGH", "new", "proc_hunter", "src", "t1", "a")]
    assert len(filter_contains(items, "proc", lambda i: i.module_id)) == 1
    assert len(filter_contains(items, "XYZ", lambda i: i.module_id)) == 0


def test_filter_time_range():
    items = [
        {"timestamp": "2026-01-01T00:00:00+00:00", "v": 1},
        {"timestamp": "2026-01-02T00:00:00+00:00", "v": 2},
        {"timestamp": "2026-01-03T00:00:00+00:00", "v": 3},
    ]
    result = filter_time_range(items, "2026-01-02T00:00:00+00:00", None)
    assert [r["v"] for r in result] == [2, 3]
    result = filter_time_range(items, None, "2026-01-02T00:00:00+00:00")
    assert [r["v"] for r in result] == [1, 2]
    result = filter_time_range(
        items, "2026-01-02T00:00:00+00:00", "2026-01-02T00:00:00+00:00"
    )
    assert [r["v"] for r in result] == [2]


def test_sort_items_by_severity_highest_first():
    items = [
        _Synthetic("LOW", "new", "a", "s", "t1", "a"),
        _Synthetic("CRITICAL", "new", "a", "s", "t2", "b"),
        _Synthetic("HIGH", "new", "a", "s", "t3", "c"),
    ]
    ordered = sort_items(items, "severity", reverse=True, key_getter=severity_sort_key)
    severities = [i.severity for i in ordered]
    assert severities == ["CRITICAL", "HIGH", "LOW"]


def test_compose_filters_applies_chain():
    items = [
        _Synthetic("HIGH", "new", "mod_a", "src_a", "t1", "Suspicious"),
        _Synthetic("LOW", "new", "mod_b", "src_b", "t2", "Benign"),
        _Synthetic("HIGH", "resolved", "mod_a", "src_a", "t3", "Other"),
    ]
    result = compose_filters(
        items,
        search="suspicious",
        search_fields=lambda i: [i.title],
        severity="HIGH",
        module="mod_a",
    )
    assert len(result) == 1
    assert result[0].title == "Suspicious"


__all__ = [
    "test_compose_filters_applies_chain",
    "test_filter_contains_substring",
    "test_filter_enum_exact_match",
    "test_filter_search_case_insensitive_substring",
    "test_filter_time_range",
    "test_sort_items_by_severity_highest_first",
]
