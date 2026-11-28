"""Feed integration interfaces (T-07-03).

Opt-in feeds (NVD, OSV, vendor advisories, Homebrew metadata), freshness
tracking, and stale-data surfacing. Synthetic fixtures only; the raw network
fetch is monkeypatched so no live network call is ever made in tests.
"""

from __future__ import annotations

from datetime import UTC

from core.threat_intel.feeds import (
    FeedManager,
)


def _nvd_payload() -> str:
    import json

    return json.dumps(
        {
            "vulnerabilities": [
                {"cve": {"id": "CVE-2024-TEST-001"}},
                {"cve": {"id": "CVE-2024-TEST-002"}},
            ]
        }
    )


def _generic_payload() -> str:
    import json

    return json.dumps(
        {
            "advisories": [
                {
                    "id": "VEND-2024-001",
                    "vendor": "ExampleVendor",
                    "product": "ExampleApp",
                    "affected_ranges": [">=1.0,<2.0"],
                    "fixed_versions": ["2.0"],
                    "severity": "HIGH",
                }
            ]
        }
    )


def test_feeds_are_disabled_by_default_opt_in():
    manager = FeedManager()
    for source_id in manager.feed_ids():
        assert manager.is_enabled(source_id) is False


def test_default_feeds_include_nvd_osv_vendor_homebrew():
    manager = FeedManager()
    ids = set(manager.feed_ids())
    assert {"nvd", "osv", "vendor_advisories", "homebrew_metadata"} <= ids


def test_fetch_disabled_feed_returns_empty_no_network():
    manager = FeedManager()
    result = manager.fetch("nvd")
    assert result.source_id == "nvd"
    assert result.advisories == []
    assert result.stale is True
    assert result.error is not None and "opt-in" in result.error


def test_fetch_enabled_feed_uses_stubbed_network_no_live_calls():
    manager = FeedManager()
    manager.enable("nvd")

    calls = 0

    def fake_fetch(feed):
        nonlocal calls
        calls += 1
        return _nvd_payload()

    manager._fetch_raw = fake_fetch
    result = manager.fetch("nvd")

    assert calls == 1  # the stub, not the real network, was used
    assert result.stale is False
    assert len(result.advisories) == 2
    ids = {a.advisory_id for a in result.advisories}
    assert ids == {"CVE-2024-TEST-001", "CVE-2024-TEST-002"}
    assert all(a.vendor == "nvd" for a in result.advisories)
    assert manager.is_enabled("nvd") is True
    assert manager.get_feed("nvd").last_fetched is not None


def test_fetch_all_skips_disabled_feeds():
    manager = FeedManager()
    manager.enable("nvd")

    calls = 0

    def fake_fetch(feed):
        nonlocal calls
        calls += 1
        return _nvd_payload()

    manager._fetch_raw = fake_fetch
    results = manager.fetch_all()

    # Only the enabled nvd feed is fetched; osv/vendor/homebrew stay disabled.
    assert set(results) == {"nvd"}
    assert calls == 1


def test_generic_parser_binds_vendor_product_and_ranges():
    manager = FeedManager()
    advisories = manager._parse_generic(_generic_payload())
    assert len(advisories) == 1
    adv = advisories[0]
    assert adv.advisory_id == "VEND-2024-001"
    assert adv.vendor == "ExampleVendor"
    assert adv.product == "ExampleApp"
    assert adv.affected_ranges == [">=1.0,<2.0"]
    assert adv.fixed_versions == ["2.0"]
    assert adv.severity == "HIGH"


def test_stale_detection_never_fetched_is_stale():
    manager = FeedManager()
    assert manager.is_stale("nvd") is True
    assert "nvd" in manager.stale_sources()


def test_stale_detection_after_fetch_is_fresh():
    manager = FeedManager()
    manager.enable("nvd")
    manager._fetch_raw = lambda feed: _nvd_payload()
    manager.fetch("nvd")
    assert manager.is_stale("nvd") is False
    assert "nvd" not in manager.stale_sources()  # fetched feed is fresh
    # Disabled feeds that were never fetched remain stale.
    assert manager.is_stale("osv") is True


def test_stale_detection_expired_ttl():
    manager = FeedManager()
    feed = manager.get_feed("nvd")
    feed.enabled = True
    # Simulate a fetch long ago by backdating last_fetched beyond the TTL.
    from datetime import datetime, timedelta

    old = (datetime.now(UTC) - timedelta(seconds=feed.ttl_seconds + 1)).isoformat()
    feed.last_fetched = old
    assert manager.is_stale("nvd") is True
    assert "nvd" in manager.stale_sources()


def test_freshness_report_shape():
    manager = FeedManager()
    report = manager.freshness_report()
    for source_id in manager.feed_ids():
        assert source_id in report
        entry = report[source_id]
        assert "name" in entry
        assert entry["enabled"] is False
        assert entry["stale"] is True
        assert entry["advisory_count"] == 0


def test_advisories_aggregates_cached_results():
    manager = FeedManager()
    manager.enable("nvd")
    manager._fetch_raw = lambda feed: _nvd_payload()
    manager.fetch("nvd")
    all_advisories = manager.advisories()
    assert len(all_advisories) == 2
