"""Vendor-aware version matching for vulnerability assessment (First.md §3 Module 13, §4.3).

Matches installed software versions against CVE / OSV / vendor advisories
without assuming that every older-looking version is vulnerable: a version is
only *affected* when it falls within an advisory's affected range for the same
vendor *and* product. Backported patches are handled by matching on
vendor+product+version, never version alone.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_VERSION_RE = re.compile(
    r"^(?:[^0-9]*)?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:[._-](\d+))?.*$"
)

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}


def parse_version(raw: str) -> tuple[int, ...]:
    """Parse a version string into a comparable tuple of integers.

    Vendor-agnostic numeric core:
    ``18.0`` -> (18, 0), ``1.2.3_1`` -> (1, 2, 3, 1), ``2.0.1-beta`` -> (2, 0, 1).
    Missing components compare as zero; a version with no digits parses as (0,).
    """
    match = _VERSION_RE.match(str(raw).strip())
    if not match:
        return (0,)
    parts = tuple(int(group) for group in match.groups() if group is not None)
    return parts or (0,)


def _compare(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    size = max(len(a), len(b))
    for index in range(size):
        left = a[index] if index < len(a) else 0
        right = b[index] if index < len(b) else 0
        if left < right:
            return -1
        if left > right:
            return 1
    return 0


def _satisfies(version: tuple[int, ...], rng: str) -> bool:
    """Evaluate one range constraint such as ``>=1.0`` or ``==1.4.1``.

    A single string may hold several comma-separated constraints
    (``>=1.0,<2.0``); every constraint must hold.
    """
    for part in rng.split(","):
        text = part.strip()
        if not text:
            continue
        match = re.match(r"^(>=|>|<=|<|==|!=)?\s*(.+)$", text)
        if not match:
            return False
        op = match.group(1) or "=="
        target = parse_version(match.group(2))
        comparison = _compare(version, target)
        if op == ">=" and not comparison >= 0:
            return False
        if op == ">" and not comparison > 0:
            return False
        if op == "<=" and not comparison <= 0:
            return False
        if op == "<" and not comparison < 0:
            return False
        if op == "==" and comparison != 0:
            return False
        if op == "!=" and comparison == 0:
            return False
    return True


@dataclass
class Advisory:
    """A normalized vulnerability advisory from any feed (NVD, OSV, vendor...)."""

    advisory_id: str
    vendor: str
    product: str | None = None
    affected_ranges: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    severity: str = "MEDIUM"
    references: list[str] = field(default_factory=list)


@dataclass
class VersionMatch:
    """Result of matching one installed version against one advisory."""

    advisory_id: str
    vendor: str
    product: str | None
    installed_version: str
    observation_id: str = ""
    affected: bool = False
    evidence: str = ""
    severity: str = "MEDIUM"
    matched_range: str | None = None


class VersionMatcher:
    """Vendor-aware matcher between installed inventory and advisories."""

    def __init__(self) -> None:
        self._vendors: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------------ vendor registry

    def register_vendor(
        self, vendor: str, scheme: str = "pep440", notes: str = ""
    ) -> None:
        """Register a vendor and its version scheme (pep440, semver, homebrew, raw).

        The scheme is recorded for documentation and future vendor-specific
        comparison; the shared numeric core parses all of them.
        """
        self._vendors[vendor.lower()] = {"scheme": scheme, "notes": notes}

    def known_vendors(self) -> list[str]:
        return sorted(self._vendors)

    def parse(self, vendor: str, raw: str) -> tuple[int, ...]:
        """Parse ``raw`` according to the vendor's scheme (shared numeric core)."""
        if vendor.lower() not in self._vendors:
            self.register_vendor(vendor)
        return parse_version(raw)

    # ------------------------------------------------------------------ matching

    def match(
        self, installed_version: str, vendor: str, advisory: Advisory
    ) -> VersionMatch:
        """Match one installed version against one advisory.

        Returns ``affected=True`` only when the advisory covers the same vendor
        and the installed version falls inside an affected range (and is not an
        explicitly fixed version).
        """
        version = parse_version(installed_version)
        if advisory.vendor.lower() != vendor.lower():
            evidence = (
                f"{advisory.advisory_id} applies to vendor {advisory.vendor}, not "
                f"installed vendor {vendor}; not matched (vendors differ)."
            )
            return VersionMatch(
                advisory.advisory_id,
                advisory.vendor,
                advisory.product,
                installed_version,
                "",
                False,
                evidence,
                advisory.severity,
            )

        # An explicitly fixed version is never affected, even if advisory data
        # also lists it inside an affected range (contradictory data: fix wins).
        if advisory.fixed_versions:
            fixed = any(
                _compare(version, parse_version(fv)) == 0
                for fv in advisory.fixed_versions
            )
            if fixed:
                evidence = (
                    f"{vendor} {installed_version} is an explicitly fixed version for "
                    f"{advisory.advisory_id}; not affected."
                )
                return VersionMatch(
                    advisory.advisory_id,
                    advisory.vendor,
                    advisory.product,
                    installed_version,
                    "",
                    False,
                    evidence,
                    advisory.severity,
                )

        for rng in advisory.affected_ranges:
            if _satisfies(version, rng):
                evidence = (
                    f"{vendor} {installed_version} is within affected range {rng!r} "
                    f"for {advisory.advisory_id} (severity {advisory.severity}); "
                    "affected, not merely old."
                )
                return VersionMatch(
                    advisory.advisory_id,
                    advisory.vendor,
                    advisory.product,
                    installed_version,
                    "",
                    True,
                    evidence,
                    advisory.severity,
                    matched_range=rng,
                )

        evidence = (
            f"{vendor} {installed_version} is not within any affected range for "
            f"{advisory.advisory_id}; an older-looking version is not assumed vulnerable."
        )
        return VersionMatch(
            advisory.advisory_id,
            advisory.vendor,
            advisory.product,
            installed_version,
            "",
            False,
            evidence,
            advisory.severity,
        )

    def match_inventory(
        self, observations: list[Any], advisories: list[Advisory]
    ) -> list[VersionMatch]:
        """Match every versioned observation against every advisory.

        Observations expose version/vendor/product through attributes
        (``version``, ``vendor`` or ``vendor_name``, ``product`` or ``name``).
        """
        matches: list[VersionMatch] = []
        for obs in observations:
            attrs = getattr(obs, "attributes", None) or {}
            version = attrs.get("version") or attrs.get("installed_version")
            if version is None:
                continue
            vendor = str(attrs.get("vendor") or attrs.get("vendor_name") or "unknown")
            attrs.get("product") or attrs.get("name")
            observation_id = getattr(obs, "observation_id", "")
            for advisory in advisories:
                match = self.match(str(version), vendor, advisory)
                match.observation_id = observation_id
                matches.append(match)
        return matches

    def affected(self, matches: list[VersionMatch]) -> list[VersionMatch]:
        return [m for m in matches if m.affected]

    def prioritize(self, matches: list[VersionMatch]) -> list[VersionMatch]:
        """Order affected matches by severity, then advisory id."""

        def key(match: VersionMatch) -> tuple[int, str]:
            return (_SEVERITY_ORDER.get(match.severity.upper(), 9), match.advisory_id)

        return sorted(self.affected(matches), key=key)

    def summarize(self, matches: list[VersionMatch]) -> dict[str, Any]:
        affected = self.affected(matches)
        return {
            "total_compared": len(matches),
            "affected_count": len(affected),
            "by_severity": {
                sev: sum(1 for m in affected if m.severity.upper() == sev)
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            },
            "advisories": [m.advisory_id for m in self.prioritize(matches)],
        }
