"""Threat-intel feed integration (First.md §4.3).

Feed sources (NVD, OSV, vendor advisories, Homebrew metadata) are opt-in and
disabled by default. Freshness is tracked per source using a TTL; stale or
expired data is surfaced explicitly, never silently treated as current.
External lookups are opt-in and hash-only by default; tests never make live
network calls (the raw fetch is injected/monkeypatched).
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from core.threat_intel.version_matcher import Advisory


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


@dataclass
class FeedSource:
    """A single threat-intel feed source with freshness tracking."""

    id: str
    name: str
    url: str
    ttl_seconds: int
    enabled: bool = False
    last_fetched: str | None = None
    etag: str | None = None
    advisory_count: int = 0
    last_error: str | None = None

    @property
    def is_stale(self) -> bool:
        """True when the feed has never been fetched or its TTL has elapsed."""
        if self.last_fetched is None:
            return True
        fetched = _parse_iso(self.last_fetched)
        if fetched is None:
            return True
        return datetime.now(UTC) - fetched > timedelta(seconds=self.ttl_seconds)


@dataclass
class FeedResult:
    """Result of fetching one feed source."""

    source_id: str
    advisories: list[Advisory]
    fetched_at: str
    stale: bool
    error: str | None = None


DEFAULT_FEEDS = (
    FeedSource(
        "nvd",
        "National Vulnerability Database",
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        86400,
    ),
    FeedSource(
        "osv",
        "Open Source Vulnerabilities",
        "https://api.osv.dev/v1/query",
        86400,
    ),
    FeedSource("vendor_advisories", "Vendor Security Advisories", "", 86400),
    FeedSource("homebrew_metadata", "Homebrew Metadata", "", 86400),
)


class FeedManager:
    """Manage threat-intel feeds with opt-in access and freshness tracking.

    Feeds are disabled by default and must be explicitly enabled (opt-in). Only
    enabled feeds are fetched. Freshness is tracked per source; ``is_stale`` /
    ``stale_sources`` / ``freshness_report`` surface stale data so callers can
    decide whether to trust cached advisories.
    """

    def __init__(self, feeds: dict[str, FeedSource] | None = None) -> None:
        self._feeds: dict[str, FeedSource] = {}
        self._results: dict[str, FeedResult] = {}
        if feeds is None:
            for feed in DEFAULT_FEEDS:
                # Construct a fresh copy per manager so enabling/staling one
                # manager never leaks into another (DEFAULT_FEEDS is shared).
                self._feeds[feed.id] = FeedSource(
                    id=feed.id,
                    name=feed.name,
                    url=feed.url,
                    ttl_seconds=feed.ttl_seconds,
                    enabled=feed.enabled,
                )
        else:
            self._feeds = dict(feeds)

    # ------------------------------------------------------------------ configuration

    def feed_ids(self) -> list[str]:
        return sorted(self._feeds)

    def get_feed(self, source_id: str) -> FeedSource | None:
        return self._feeds.get(source_id)

    def is_enabled(self, source_id: str) -> bool:
        feed = self._feeds.get(source_id)
        return bool(feed is not None and feed.enabled)

    def enable(self, source_id: str) -> None:
        """Opt into a feed source (opt-in; disabled by default)."""
        feed = self._feeds.get(source_id)
        if feed is not None:
            feed.enabled = True

    def disable(self, source_id: str) -> None:
        feed = self._feeds.get(source_id)
        if feed is not None:
            feed.enabled = False

    # ------------------------------------------------------------------ fetching (opt-in)

    def fetch(self, source_id: str) -> FeedResult:
        """Fetch advisories from one feed source.

        Disabled feeds are never fetched. Network access happens only for
        enabled feeds; the raw HTTP call is performed by :meth:`_fetch_raw`,
        which tests inject so no live network is used.
        """
        feed = self._feeds.get(source_id)
        if feed is None:
            raise KeyError(f"unknown feed source {source_id!r}")
        if not feed.enabled:
            return FeedResult(
                source_id,
                [],
                _utc_now(),
                stale=True,
                error="feed not enabled (opt-in)",
            )
        fetched_at = _utc_now()
        try:
            raw = self._fetch_raw(feed)
            advisories = self._parse(feed, raw)
            feed.last_fetched = fetched_at
            feed.etag = None
            feed.advisory_count = len(advisories)
            feed.last_error = None
            result = FeedResult(source_id, advisories, fetched_at, stale=False)
        except Exception as exc:
            feed.last_error = str(exc)
            result = FeedResult(source_id, [], fetched_at, stale=True, error=str(exc))
        self._results[source_id] = result
        return result

    def fetch_all(self) -> dict[str, FeedResult]:
        """Fetch every enabled feed; disabled feeds are skipped."""
        results: dict[str, FeedResult] = {}
        for source_id in self._feeds:
            if self.is_enabled(source_id):
                results[source_id] = self.fetch(source_id)
        return results

    # ------------------------------------------------------------------ raw network (injectable in tests)

    def _fetch_raw(self, feed: FeedSource) -> str:
        """Perform the raw HTTP fetch.

        Intentionally a separable method so tests can monkeypatch it and prove
        no live network call is made.
        """
        if not feed.url:
            raise ValueError(f"feed {feed.id} has no configured endpoint")
        req = urllib.request.Request(
            feed.url, headers={"User-Agent": "MacSOC-FeedManager/0.1"}
        )
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.read().decode("utf-8")

    # ------------------------------------------------------------------ parsing into Advisories (vendor-aware)

    def _parse(self, feed: FeedSource, raw: str) -> list[Advisory]:
        parser = {
            "nvd": self._parse_nvd,
            "osv": self._parse_osv,
            "vendor_advisories": self._parse_vendor_advisories,
            "homebrew_metadata": self._parse_homebrew_metadata,
        }.get(feed.id, self._parse_generic)
        return parser(raw)

    @staticmethod
    def _parse_nvd(raw: str) -> list[Advisory]:
        advisories: list[Advisory] = []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return advisories
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {}) if isinstance(item, dict) else {}
            cve_id = cve.get("id") if isinstance(cve, dict) else None
            if not cve_id:
                continue
            # NVD records the CVE id; version matching binds it to the installed
            # vendor/product via affected ranges in structured advisories.
            advisories.append(
                Advisory(
                    advisory_id=str(cve_id),
                    vendor="nvd",
                    product=None,
                    affected_ranges=[],
                    fixed_versions=[],
                    severity="MEDIUM",
                    references=[f"https://nvd.nist.gov/vuln/{cve_id}"],
                )
            )
        return advisories

    @staticmethod
    def _parse_osv(raw: str) -> list[Advisory]:
        advisories: list[Advisory] = []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return advisories
        for item in data.get("vulns", []):
            if not isinstance(item, dict):
                continue
            advisories.append(
                Advisory(
                    advisory_id=str(item.get("id", "osv-unknown")),
                    vendor="osv",
                    product=None,
                    affected_ranges=[],
                    fixed_versions=[],
                    severity="MEDIUM",
                )
            )
        return advisories

    @staticmethod
    def _parse_vendor_advisories(raw: str) -> list[Advisory]:
        return FeedManager._parse_generic(raw)

    @staticmethod
    def _parse_homebrew_metadata(raw: str) -> list[Advisory]:
        return FeedManager._parse_generic(raw)

    @staticmethod
    def _parse_generic(raw: str) -> list[Advisory]:
        advisories: list[Advisory] = []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return advisories
        items = data if isinstance(data, list) else data.get("advisories", [])
        for item in items:
            if not isinstance(item, dict):
                continue
            advisories.append(
                Advisory(
                    advisory_id=str(item.get("id", "unknown")),
                    vendor=str(item.get("vendor", "unknown")),
                    product=item.get("product"),
                    affected_ranges=list(item.get("affected_ranges") or []),
                    fixed_versions=list(item.get("fixed_versions") or []),
                    severity=str(item.get("severity", "MEDIUM")),
                    references=list(item.get("references") or []),
                )
            )
        return advisories

    # ------------------------------------------------------------------ cached advisories & freshness

    def advisories(self) -> list[Advisory]:
        """All cached advisories from fetched feeds."""
        result: list[Advisory] = []
        for fr in self._results.values():
            result.extend(fr.advisories)
        return result

    def is_stale(self, source_id: str) -> bool:
        feed = self._feeds.get(source_id)
        return feed is None or feed.is_stale

    def stale_sources(self) -> list[str]:
        return sorted(sid for sid in self._feeds if self.is_stale(sid))

    def freshness_report(self) -> dict[str, Any]:
        return {
            sid: {
                "name": feed.name,
                "enabled": feed.enabled,
                "last_fetched": feed.last_fetched,
                "ttl_seconds": feed.ttl_seconds,
                "stale": feed.is_stale,
                "advisory_count": feed.advisory_count,
                "last_error": feed.last_error,
            }
            for sid, feed in self._feeds.items()
        }
