"""Threat Intelligence IOC store (First.md §4.3, §6.1 IOC).

Local store of indicators of compromise with source attribution, confidence,
first/last seen, expiration, and tags. Supports hash / IP / domain indicator
types. External lookups are opt-in; this store is local-only and works with
external access disabled. Expired IOCs are excluded from matching.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from core.contracts import IOC


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _is_expired(ioc: IOC) -> bool:
    if ioc.expiration is None:
        return False
    try:
        expires = datetime.fromisoformat(ioc.expiration)
    except ValueError:
        return False
    return datetime.now(UTC) >= expires


@dataclass
class IOCMatch:
    """A matched IOC with the indicator that triggered it."""

    ioc: IOC
    indicator_type: str
    indicator_value: str


class IOCStore:
    """Local IOC store with source attribution and expiration.

    * Local-only mode: external access is disabled by default; enabling it is an
      explicit opt-in and does not by itself perform any network lookup.
    * ``match`` / ``match_any`` exclude expired IOCs.
    * ``prune_expired`` removes expired indicators from the store.
    """

    def __init__(self) -> None:
        self._iocs: dict[str, IOC] = {}
        self._by_value: dict[tuple[str, str], str] = {}  # (type, value) -> ioc_id
        self._external_access_enabled = False

    # ------------------------------------------------------------------ external access (opt-in)

    def is_external_access_enabled(self) -> bool:
        return self._external_access_enabled

    def enable_external_access(self) -> None:
        """Explicit opt-in to external enrichment (disabled by default)."""
        self._external_access_enabled = True

    def disable_external_access(self) -> None:
        self._external_access_enabled = False

    # ------------------------------------------------------------------ add / get

    def add_ioc(self, ioc: IOC) -> None:
        """Register or update an IOC. Re-adding the same (type, value) updates it."""
        self._iocs[ioc.ioc_id] = ioc
        self._by_value[(ioc.indicator_type, ioc.indicator_value)] = ioc.ioc_id

    def get_ioc(self, ioc_id: str) -> IOC | None:
        return self._iocs.get(ioc_id)

    def list_iocs(
        self, *, source: str | None = None, active_only: bool = True
    ) -> list[IOC]:
        result = list(self._iocs.values())
        if source is not None:
            result = [i for i in result if i.source == source]
        if active_only:
            result = [i for i in result if not _is_expired(i)]
        result.sort(key=lambda i: i.first_seen)
        return result

    # ------------------------------------------------------------------ local matching

    def match(self, indicator_type: str, indicator_value: str) -> list[IOCMatch]:
        """Return active (non-expired) IOCs matching ``(type, value)``.

        Exact match on value; expired IOCs are excluded.
        """
        ioc_id = self._by_value.get((indicator_type, indicator_value))
        if ioc_id is None:
            return []
        ioc = self._iocs.get(ioc_id)
        if ioc is None or _is_expired(ioc):
            return []
        return [
            IOCMatch(
                ioc=ioc, indicator_type=indicator_type, indicator_value=indicator_value
            )
        ]

    def match_any(
        self, indicator_type: str, values: list[str]
    ) -> dict[str, list[IOCMatch]]:
        """Match multiple values of one type; returns only values with a hit."""
        hits: dict[str, list[IOCMatch]] = {}
        for value in values:
            matched = self.match(indicator_type, value)
            if matched:
                hits[value] = matched
        return hits

    # ------------------------------------------------------------------ expiration

    def expired(self) -> list[IOC]:
        return [ioc for ioc in self._iocs.values() if _is_expired(ioc)]

    def prune_expired(self) -> int:
        """Remove expired IOCs. Returns the number removed."""
        to_remove = [ioc_id for ioc_id, ioc in self._iocs.items() if _is_expired(ioc)]
        for ioc_id in to_remove:
            ioc = self._iocs.pop(ioc_id)
            self._by_value.pop((ioc.indicator_type, ioc.indicator_value), None)
        return len(to_remove)

    # ------------------------------------------------------------------ introspection

    def count(self) -> int:
        return len(self._iocs)

    def count_by_source(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for ioc in self._iocs.values():
            counts[ioc.source] = counts.get(ioc.source, 0) + 1
        return dict(sorted(counts.items()))

    def summary(self) -> dict[str, Any]:
        return {
            "total": len(self._iocs),
            "active": len(self.list_iocs(active_only=True)),
            "expired": len(self.expired()),
            "external_access_enabled": self._external_access_enabled,
            "by_source": self.count_by_source(),
            "by_type": self._count_by_type(),
        }

    def _count_by_type(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for ioc in self._iocs.values():
            counts[ioc.indicator_type] = counts.get(ioc.indicator_type, 0) + 1
        return dict(sorted(counts.items()))
