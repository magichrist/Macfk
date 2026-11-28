"""Threat Intelligence IOC store (T-07-04).

IOC normalization, source attribution, confidence, first/last seen, expiration,
tags, local matching. Expired IOCs excluded; local-only mode works with
external access disabled. Synthetic fixtures only.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from core.contracts import IOC
from core.threat_intel.ioc_store import IOCStore


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _make_ioc(
    ioc_id: str,
    indicator_type: str,
    indicator_value: str,
    source: str = "local",
    expiration: str | None = None,
    tags: list[str] | None = None,
) -> IOC:
    return IOC(
        ioc_id=ioc_id,
        indicator_type=indicator_type,
        indicator_value=indicator_value,
        source=source,
        confidence="HIGH",
        first_seen=_utc_now(),
        last_seen=_utc_now(),
        expiration=expiration,
        tags=list(tags or []),
    )


def _future() -> str:
    return (datetime.now(UTC) + timedelta(days=30)).isoformat()


def _past() -> str:
    return (datetime.now(UTC) - timedelta(days=1)).isoformat()


def test_add_and_get_ioc():
    store = IOCStore()
    ioc = _make_ioc("ioc-1", "sha256", "aa" * 32, source="local", tags=["malware"])
    store.add_ioc(ioc)
    assert store.get_ioc("ioc-1") is ioc
    assert store.count() == 1


def test_match_hash_returns_attributed_ioc():
    store = IOCStore()
    ioc = _make_ioc("ioc-1", "sha256", "aa" * 32, source="virus_total", tags=["trojan"])
    store.add_ioc(ioc)
    matches = store.match("sha256", "aa" * 32)
    assert len(matches) == 1
    assert matches[0].ioc.source == "virus_total"
    assert matches[0].ioc.confidence == "HIGH"
    assert matches[0].ioc.tags == ["trojan"]
    assert matches[0].indicator_value == "aa" * 32


def test_match_ip_and_domain_types():
    store = IOCStore()
    store.add_ioc(_make_ioc("ioc-2", "ipv4", "1.2.3.4", source="local"))
    store.add_ioc(_make_ioc("ioc-3", "domain", "evil.example.com", source="local"))
    assert len(store.match("ipv4", "1.2.3.4")) == 1
    assert len(store.match("domain", "evil.example.com")) == 1
    assert store.match("ipv4", "9.9.9.9") == []


def test_match_case_sensitive_value():
    store = IOCStore()
    store.add_ioc(_make_ioc("ioc-1", "domain", "Evil.Example.com"))
    assert store.match("domain", "evil.example.com") == []
    assert len(store.match("domain", "Evil.Example.com")) == 1


def test_expired_ioc_excluded_from_match_and_list():
    store = IOCStore()
    store.add_ioc(_make_ioc("ioc-1", "sha256", "aa" * 32, expiration=_past()))
    store.add_ioc(_make_ioc("ioc-2", "sha256", "bb" * 32, expiration=_future()))
    assert store.match("sha256", "aa" * 32) == []
    assert len(store.match("sha256", "bb" * 32)) == 1
    actives = store.list_iocs(active_only=True)
    assert len(actives) == 1
    assert actives[0].ioc_id == "ioc-2"
    assert len(store.expired()) == 1


def test_prune_expired_removes_only_expired():
    store = IOCStore()
    store.add_ioc(_make_ioc("ioc-1", "sha256", "aa" * 32, expiration=_past()))
    store.add_ioc(_make_ioc("ioc-2", "sha256", "bb" * 32, expiration=_future()))
    assert store.prune_expired() == 1
    assert store.count() == 1
    assert store.get_ioc("ioc-2") is not None


def test_external_access_disabled_by_default_local_only():
    store = IOCStore()
    assert store.is_external_access_enabled() is False
    # Local matching still works with external access disabled.
    store.add_ioc(_make_ioc("ioc-1", "sha256", "aa" * 32))
    assert len(store.match("sha256", "aa" * 32)) == 1


def test_enable_disable_external_access_is_opt_in():
    store = IOCStore()
    store.enable_external_access()
    assert store.is_external_access_enabled() is True
    store.disable_external_access()
    assert store.is_external_access_enabled() is False


def test_list_iocs_filter_by_source():
    store = IOCStore()
    store.add_ioc(_make_ioc("ioc-1", "sha256", "aa" * 32, source="virus_total"))
    store.add_ioc(_make_ioc("ioc-2", "sha256", "bb" * 32, source="local"))
    vt = store.list_iocs(source="virus_total")
    assert len(vt) == 1
    assert vt[0].ioc_id == "ioc-1"


def test_match_any_returns_only_hits():
    store = IOCStore()
    store.add_ioc(_make_ioc("ioc-1", "sha256", "aa" * 32))
    store.add_ioc(_make_ioc("ioc-2", "sha256", "cc" * 32))
    hits = store.match_any("sha256", ["aa" * 32, "dd" * 32, "cc" * 32])
    assert set(hits) == {"aa" * 32, "cc" * 32}
    assert len(hits["aa" * 32]) == 1


def test_summary_counts():
    store = IOCStore()
    store.add_ioc(_make_ioc("ioc-1", "sha256", "aa" * 32, source="local"))
    store.add_ioc(_make_ioc("ioc-2", "ipv4", "1.2.3.4", source="local"))
    store.add_ioc(_make_ioc("ioc-3", "sha256", "bb" * 32, expiration=_past()))
    summary = store.summary()
    assert summary["total"] == 3
    assert summary["active"] == 2
    assert summary["expired"] == 1
    assert summary["external_access_enabled"] is False
    assert summary["by_type"]["sha256"] == 2
    assert summary["by_type"]["ipv4"] == 1
