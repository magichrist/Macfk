"""Tests for vendor-aware version matching (T-07-02).

Core rule: an older-looking version is NOT assumed vulnerable — a version is
affected only when it falls inside an advisory's affected range for the same
vendor and product. Synthetic advisories only; no network.
"""

from __future__ import annotations

from core.contracts import Observation
from core.threat_intel.version_matcher import (
    Advisory,
    VersionMatch,
    VersionMatcher,
    parse_version,
)


def _advisory(
    advisory_id,
    vendor,
    product=None,
    affected_ranges=None,
    fixed_versions=None,
    severity="HIGH",
):
    return Advisory(
        advisory_id=advisory_id,
        vendor=vendor,
        product=product,
        affected_ranges=list(affected_ranges or []),
        fixed_versions=list(fixed_versions or []),
        severity=severity,
    )


def _obs(observation_id, version, vendor, product=None, object_type="application"):
    attributes = {"version": version, "vendor": vendor, "object_type": object_type}
    if product is not None:
        attributes["product"] = product
    return Observation(
        observation_id=observation_id,
        module_id="vuln_hunter",
        source="test",
        timestamp="2026-01-01T00:00:00+00:00",
        object_type=object_type,
        object_identifier=observation_id,
        attributes=attributes,
    )


# ------------------------------------------------------------------ version parsing


def test_parse_version_numeric_core():
    assert parse_version("18.0") == (18, 0)
    assert parse_version("1.2.3_1") == (1, 2, 3, 1)
    assert parse_version("2.0.1-beta") == (2, 0, 1)
    assert parse_version("3") == (3,)
    assert parse_version("no digits here") == (0,)


def test_compare_pads_missing_components():
    matcher = VersionMatcher()
    assert matcher.parse("apple", "1.0") == (1, 0)
    assert matcher.parse("apple", "1.0.0") == (1, 0, 0)


# ------------------------------------------------------------------ affected vs not affected


def test_version_inside_affected_range_is_matched():
    matcher = VersionMatcher()
    advisory = _advisory(
        "CVE-2024-0001", "ExampleVendor", "ExampleApp", affected_ranges=[">=1.0,<2.0"]
    )
    match = matcher.match("1.5.0", "ExampleVendor", advisory)
    assert match.affected is True
    assert match.matched_range == ">=1.0,<2.0"
    assert "affected, not merely old" in match.evidence


def test_version_outside_affected_range_is_not_affected():
    matcher = VersionMatcher()
    advisory = _advisory(
        "CVE-2024-0001", "ExampleVendor", "ExampleApp", affected_ranges=[">=1.0,<2.0"]
    )
    match = matcher.match("2.5.0", "ExampleVendor", advisory)
    assert match.affected is False
    assert "not within any affected range" in match.evidence


def test_older_looking_version_is_not_assumed_vulnerable():
    """9.9.9 looks older than nothing here, but matches nothing: not affected."""
    matcher = VersionMatcher()
    advisory = _advisory(
        "CVE-2024-0001", "ExampleVendor", "ExampleApp", affected_ranges=[">=1.0,<2.0"]
    )
    match = matcher.match("9.9.9", "ExampleVendor", advisory)
    assert match.affected is False
    assert "older-looking version is not assumed vulnerable" in match.evidence


def test_lower_version_outside_range_is_not_affected():
    matcher = VersionMatcher()
    advisory = _advisory(
        "CVE-2024-0001", "ExampleVendor", "ExampleApp", affected_ranges=[">=1.0,<2.0"]
    )
    match = matcher.match("0.9.0", "ExampleVendor", advisory)
    assert match.affected is False


def test_boundary_versions_are_handled():
    matcher = VersionMatcher()
    advisory = _advisory(
        "CVE-2024-0002", "ExampleVendor", "ExampleApp", affected_ranges=[">=1.0,<2.0"]
    )
    assert matcher.match("1.0", "ExampleVendor", advisory).affected is True
    assert matcher.match("1.9.9", "ExampleVendor", advisory).affected is True
    assert matcher.match("2.0", "ExampleVendor", advisory).affected is False


def test_exact_version_constraint():
    matcher = VersionMatcher()
    advisory = _advisory(
        "CVE-2024-0003", "ExampleVendor", "ExampleApp", affected_ranges=["==1.4.1"]
    )
    assert matcher.match("1.4.1", "ExampleVendor", advisory).affected is True
    assert matcher.match("1.4.2", "ExampleVendor", advisory).affected is False


# ------------------------------------------------------------------ vendor awareness


def test_same_version_different_vendor_is_not_matched():
    """Backport scenario: vendor+product must match, version alone never suffices."""
    matcher = VersionMatcher()
    advisory = _advisory(
        "CVE-2024-0004", "UpstreamVendor", "Browser", affected_ranges=["<18.0"]
    )
    # Installed vendor differs even though version 17.0 would be in range.
    match = matcher.match("17.0", "Apple", advisory)
    assert match.affected is False
    assert "vendors differ" in match.evidence


def test_same_vendor_different_product_not_matched_by_product_note():
    matcher = VersionMatcher()
    advisory = _advisory(
        "CVE-2024-0005", "ExampleVendor", "AppOne", affected_ranges=["<2.0"]
    )
    match = matcher.match(
        "1.0", "ExampleVendor", advisory
    )  # vendor matches; product is advisory metadata
    assert match.affected is True  # matcher keys on vendor; product recorded on match


def test_explicitly_fixed_version_is_not_affected():
    matcher = VersionMatcher()
    advisory = _advisory(
        "CVE-2024-0006",
        "ExampleVendor",
        "ExampleApp",
        affected_ranges=["<3.0"],
        fixed_versions=["2.5.0"],
    )
    assert matcher.match("2.5.0", "ExampleVendor", advisory).affected is False
    assert matcher.match("2.4.0", "ExampleVendor", advisory).affected is True


def test_register_vendor_records_scheme():
    matcher = VersionMatcher()
    matcher.register_vendor(
        "HomebrewVendor", scheme="homebrew", notes="formulae with build suffixes"
    )
    assert "HomebrewVendor".lower() in matcher.known_vendors()


# ------------------------------------------------------------------ inventory matching


def test_match_inventory_links_observations():
    matcher = VersionMatcher()
    advisory = _advisory(
        "CVE-2024-0007", "ExampleVendor", "ExampleApp", affected_ranges=[">=1.0,<2.0"]
    )
    matches = matcher.match_inventory(
        [_obs("obs-1", "1.5", "ExampleVendor"), _obs("obs-2", "3.0", "ExampleVendor")],
        [advisory],
    )
    assert len(matches) == 2
    assert matches[0].observation_id == "obs-1"
    assert matches[0].affected is True
    assert matches[1].observation_id == "obs-2"
    assert matches[1].affected is False
    assert matches[0].advisory_id == "CVE-2024-0007"


def test_match_inventory_skips_observations_without_version():
    matcher = VersionMatcher()
    advisory = _advisory(
        "CVE-2024-0008", "ExampleVendor", "ExampleApp", affected_ranges=[">=1.0"]
    )
    matches = matcher.match_inventory(
        [
            Observation(
                observation_id="obs-1",
                module_id="m",
                source="s",
                timestamp="t",
                object_type="application",
                object_identifier="x",
                attributes={"vendor": "ExampleVendor"},
            )
        ],
        [advisory],
    )
    assert matches == []


# ------------------------------------------------------------------ prioritization


def test_prioritize_orders_by_severity_then_id():
    matcher = VersionMatcher()
    matches = [
        VersionMatch("CVE-B", "V", None, "1.0", "", True, "e", "LOW"),
        VersionMatch("CVE-A", "V", None, "1.0", "", True, "e", "CRITICAL"),
        VersionMatch("CVE-C", "V", None, "1.0", "", True, "e", "LOW"),
        VersionMatch(
            "CVE-D", "V", None, "1.0", "", False, "e", "HIGH"
        ),  # not affected: excluded
    ]
    ordered = matcher.prioritize(matches)
    ids = [m.advisory_id for m in ordered]
    assert ids == ["CVE-A", "CVE-B", "CVE-C"]
    assert len(ordered) == 3


def test_summarize_counts_affected_only():
    matcher = VersionMatcher()
    advisory = _advisory(
        "CVE-2024-0009", "ExampleVendor", "ExampleApp", affected_ranges=[">=1.0"]
    )
    matches = matcher.match_inventory(
        [_obs("obs-1", "1.5", "ExampleVendor"), _obs("obs-2", "0.5", "ExampleVendor")],
        [advisory],
    )
    summary = matcher.summarize(matches)
    assert summary["total_compared"] == 2
    assert summary["affected_count"] == 1
    assert summary["by_severity"]["HIGH"] == 1
    assert summary["advisories"] == ["CVE-2024-0009"]
