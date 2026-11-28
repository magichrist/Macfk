"""Reputation interfaces and result type (First.md §4.3).

Reputation lookups (hash / IP / domain) are opt-in. Providers return a
:class:`ReputationResult`; confidence is an analyst belief, not a probability.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC
from typing import Any, Protocol, runtime_checkable

from core.contracts.enums import Confidence

VALID_INDICATOR_TYPES = ("hash", "ip", "domain")


@dataclass
class ReputationResult:
    """Result of a single reputation lookup."""

    indicator: str
    indicator_type: str
    source: str
    score: int | None = None  # 0-100 where higher == more malicious
    malicious: bool = False
    confidence: Confidence = Confidence.MEDIUM
    looked_up_at: str = ""
    from_cache: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.indicator_type not in VALID_INDICATOR_TYPES:
            raise ValueError(f"invalid indicator_type {self.indicator_type!r}")
        if not self.looked_up_at:
            from datetime import datetime

            self.looked_up_at = datetime.now(UTC).isoformat()


@runtime_checkable
class ReputationProvider(Protocol):
    """A reputation provider (e.g. VirusTotal). Hash-only by default."""

    def lookup_hash(self, sha256: str) -> ReputationResult | None:
        """Look up a file hash reputation. Returns None when not opted in or no data."""
        ...

    def lookup_ip(self, ip: str) -> ReputationResult | None:
        """Look up an IP reputation. Returns None when not opted in or no data."""
        ...

    def lookup_domain(self, domain: str) -> ReputationResult | None:
        """Look up a domain reputation. Returns None when not opted in or no data."""
        ...
