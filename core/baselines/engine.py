"""Baseline engine (First.md §4.4).

Snapshots normal system state (processes, approved executables, expected
persistence, normal network destinations, application inventory) and compares
the current state against a historical baseline to detect unexpected change.

Baselines are scoped to OS build, hardware, user, and configuration. A baseline
only applies to the scope it was established in; it is never assumed universal.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from core.contracts import Finding
from core.contracts.enums import Confidence, Severity


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _same_scope(a: BaselineScope, b: BaselineScope) -> bool:
    return (
        a.os_build == b.os_build
        and a.hardware == b.hardware
        and a.user == b.user
        and a.config == b.config
    )


@dataclass
class BaselineScope:
    """The context a baseline is valid for."""

    os_build: str
    hardware: str  # e.g. "arm64" / "x86_64" or model identifier
    user: str
    config: dict[str, Any] = field(default_factory=dict)

    def matches(self, other: BaselineScope) -> bool:
        return _same_scope(self, other)


@dataclass
class BaselineSnapshot:
    """A point-in-time picture of normal system state for one scope."""

    version: str
    scope: BaselineScope
    created_at: str
    processes: dict[str, dict[str, Any]] = field(default_factory=dict)
    executables: dict[str, dict[str, Any]] = field(default_factory=dict)
    persistence: dict[str, dict[str, Any]] = field(default_factory=dict)
    network_destinations: dict[str, dict[str, Any]] = field(default_factory=dict)
    applications: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass
class BaselineDiff:
    """Difference between a current state and a baseline."""

    baseline_version: str
    scope: BaselineScope
    compared_at: str
    scope_mismatched: bool = False
    processes_added: list[str] = field(default_factory=list)
    processes_removed: list[str] = field(default_factory=list)
    executables_added: list[str] = field(default_factory=list)
    executables_removed: list[str] = field(default_factory=list)
    persistence_added: list[str] = field(default_factory=list)
    persistence_removed: list[str] = field(default_factory=list)
    network_destinations_added: list[str] = field(default_factory=list)
    network_destinations_removed: list[str] = field(default_factory=list)
    applications_changed: list[dict[str, Any]] = field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return (
            self.scope_mismatched
            or bool(self.processes_added or self.processes_removed)
            or bool(self.executables_added or self.executables_removed)
            or bool(self.persistence_added or self.persistence_removed)
            or bool(
                self.network_destinations_added or self.network_destinations_removed
            )
            or bool(self.applications_changed)
        )


class BaselineEngine:
    """Create snapshots and compare current state against a baseline."""

    # ------------------------------------------------------------------ snapshots

    def create_snapshot(
        self,
        observations: list[Any],
        scope: BaselineScope,
        version: str = "v1",
    ) -> BaselineSnapshot:
        """Build a baseline snapshot from normalized observations.

        Observations are bucketed by object_type and keyed by their identifier,
        so re-collecting the same state reproduces the same snapshot.
        """
        snapshot = BaselineSnapshot(
            version=version,
            scope=scope,
            created_at=_utc_now(),
        )
        for obs in observations:
            obj_type = getattr(obs, "object_type", "") or ""
            attributes = getattr(obs, "attributes", None) or {}
            identifier = getattr(obs, "object_identifier", "") or ""

            if obj_type == "process":
                snapshot.processes[identifier] = dict(attributes)
            elif obj_type == "application":
                key = attributes.get("bundle_id") or identifier
                snapshot.applications[key] = dict(attributes)
            elif obj_type in ("executable", "approved_executable"):
                key = attributes.get("path") or identifier
                snapshot.executables[key] = dict(attributes)
            elif obj_type in ("persistence", "launchd_job"):
                snapshot.persistence[identifier] = dict(attributes)
            elif obj_type in ("network_destination", "socket"):
                key = attributes.get("destination") or identifier
                snapshot.network_destinations[key] = dict(attributes)
        return snapshot

    # ------------------------------------------------------------------ comparison

    def compare(
        self,
        current_observations: list[Any],
        baseline: BaselineSnapshot,
        current_scope: BaselineScope | None = None,
    ) -> BaselineDiff:
        """Compare current observations against a baseline.

        Returns a :class:`BaselineDiff`. When ``current_scope`` differs from the
        baseline scope, ``scope_mismatched`` is set because a baseline is not
        universal across OS builds, hardware, users, or configuration.
        """
        diff = BaselineDiff(
            baseline_version=baseline.version,
            scope=baseline.scope,
            compared_at=_utc_now(),
        )
        if current_scope is not None and not current_scope.matches(baseline.scope):
            diff.scope_mismatched = True

        current = self.create_snapshot(current_observations, baseline.scope)

        for key, attrs in current.processes.items():
            if key not in baseline.processes:
                diff.processes_added.append(key)
            elif baseline.processes[key] != attrs:
                diff.processes_added.append(f"{key} (changed)")
        for key in baseline.processes:
            if key not in current.processes:
                diff.processes_removed.append(key)

        for key, attrs in current.executables.items():
            if key not in baseline.executables:
                diff.executables_added.append(key)
            elif baseline.executables[key] != attrs:
                diff.executables_added.append(f"{key} (changed)")
        for key in baseline.executables:
            if key not in current.executables:
                diff.executables_removed.append(key)

        for key, attrs in current.persistence.items():
            if key not in baseline.persistence:
                diff.persistence_added.append(key)
        for key in baseline.persistence:
            if key not in current.persistence:
                diff.persistence_removed.append(key)

        for key, attrs in current.network_destinations.items():
            if key not in baseline.network_destinations:
                diff.network_destinations_added.append(key)
        for key in baseline.network_destinations:
            if key not in current.network_destinations:
                diff.network_destinations_removed.append(key)

        for key, attrs in current.applications.items():
            if key not in baseline.applications:
                diff.applications_changed.append(
                    {"bundle_id": key, "old": None, "new": attrs}
                )
            elif baseline.applications[key] != attrs:
                diff.applications_changed.append(
                    {"bundle_id": key, "old": baseline.applications[key], "new": attrs}
                )

        return diff

    # ------------------------------------------------------------------ scope applicability

    def applies_to(self, baseline: BaselineSnapshot, scope: BaselineScope) -> bool:
        """True when this baseline applies to ``scope`` (never universal)."""
        return scope.matches(baseline.scope)

    # ------------------------------------------------------------------ finding from diff

    def diff_finding(
        self,
        diff: BaselineDiff,
        baseline: BaselineSnapshot,
        *,
        rule_id: str = "MAC-BASELINE-001",
        module_id: str = "vuln_hunter",
    ) -> Finding | None:
        """Turn a non-empty diff into a evidence-backed finding.

        Returns None when there is no change. A baseline-diff finding is an
        investigation lead, not automatic proof of compromise.
        """
        if not diff.has_changes:
            return None

        parts: list[str] = []
        if diff.scope_mismatched:
            parts.append(
                f"scope mismatch ({diff.scope.os_build} vs baseline {baseline.scope.os_build})"
            )
        if diff.processes_added:
            parts.append(f"new processes: {', '.join(diff.processes_added)}")
        if diff.processes_removed:
            parts.append(f"stopped processes: {', '.join(diff.processes_removed)}")
        if diff.executables_added:
            parts.append(f"new executables: {', '.join(diff.executables_added)}")
        if diff.persistence_added:
            parts.append(f"new persistence: {', '.join(diff.persistence_added)}")
        if diff.network_destinations_added:
            parts.append(
                f"new network destinations: {', '.join(diff.network_destinations_added)}"
            )
        if diff.applications_changed:
            parts.append(
                f"application changes: {', '.join(a['bundle_id'] for a in diff.applications_changed)}"
            )

        description = "Baseline drift detected for " + "; ".join(parts)
        return Finding(
            finding_id=uuid4().hex,
            rule_id=rule_id,
            module_id=module_id,
            title="Baseline drift detected",
            description=description,
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            first_seen=diff.compared_at,
            last_seen=diff.compared_at,
            related_observations=sorted(
                set(
                    diff.processes_added
                    + diff.processes_removed
                    + diff.persistence_added
                    + diff.persistence_removed
                    + diff.network_destinations_added
                    + diff.network_destinations_removed
                    + [a["bundle_id"] for a in diff.applications_changed]
                )
            ),
            explanation=(
                "The current system state differs from baseline "
                f"{baseline.version}. Baselines are scoped to OS build, hardware, "
                "user, and configuration; this is an investigation lead, not "
                "automatic proof of compromise."
            ),
            recommended_actions=[
                "Review each added/removed item for legitimacy.",
                "Correlate with process, persistence, and network evidence.",
                "Re-baseline after approved change.",
            ],
            references=["First.md §4.4 Baseline Engine"],
        )
