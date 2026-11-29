"""VulnHunter module implementation (First.md §3 Module 13, §5.3).

Implements the shared :class:`core.contracts.protocol.SecurityModule` interface:
``describe()`` and ``async run(context, options) -> ModuleResult``.

Wires together the VulnHunter collector/normalizer, the shared vendor-aware
version matcher, the threat-intel feed manager and IOC store, the baseline
engine, and the declarative detection rules. External lookups are opt-in and
never performed unless explicitly enabled.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml

from core.baselines.engine import BaselineEngine, BaselineScope, BaselineSnapshot
from core.contracts import CollectionGap, Finding, ModuleResult, Observation
from core.contracts.enums import Confidence, ModuleStatus, Severity
from core.detection.engine import DetectionEngine
from core.threat_intel.feeds import FeedManager
from core.threat_intel.ioc_store import IOC, IOCStore
from core.threat_intel.version_matcher import Advisory, VersionMatcher

from .collector import InventoryCollector
from .detections import RULES_DIR
from .normalizer import InventoryNormalizer

HERE = Path(__file__).resolve().parent
MANIFEST_PATH = HERE / "manifest.yaml"


def create_module() -> "VulnHunterModule":
    return VulnHunterModule()


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _severity(value: str) -> Severity:
    try:
        return Severity(value.upper())
    except ValueError:
        return Severity.MEDIUM


def _looks_like_hash(value: str) -> bool:
    return len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value)


def _looks_like_ip(value: str) -> bool:
    parts = value.split(".")
    return len(parts) == 4 and all(p.isdigit() for p in parts)


class VulnHunterModule:
    """Software inventory and vulnerability assessment module."""

    def __init__(self) -> None:
        self.collector = InventoryCollector()
        self.normalizer = InventoryNormalizer()
        self.matcher = VersionMatcher()
        self.feed_manager = FeedManager()
        self.ioc_store = IOCStore()
        self.baseline_engine = BaselineEngine()
        self.detection_engine = DetectionEngine(RULES_DIR)

    # ------------------------------------------------------------------ describe

    def describe(self) -> dict[str, Any]:
        """Return static module metadata from the manifest."""
        data = yaml.safe_load(MANIFEST_PATH.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            data = {}
        return data

    # ------------------------------------------------------------------ run

    async def run(
        self, context: dict[str, Any], options: dict[str, Any]
    ) -> ModuleResult:
        """Execute VulnHunter and return a schema-valid ModuleResult.

        Options (all optional):
          raw_inventory    - synthetic inventory buckets (tests; bypasses host)
          advisories       - list of Advisory dicts for version matching
          iocs             - list of IOC dicts for local IOC matching
          enable_feeds     - opt into threat-intel feeds (default False)
          baseline         - BaselineSnapshot dict to compare against
          baseline_scope   - BaselineScope dict for the baseline
        """
        started_at = _utc_now()
        options = options or {}
        observations: list[Observation] = []
        findings: list[Finding] = []
        gaps: list[CollectionGap] = []

        # ------------------------------------------------------------------ collect + normalize
        raw_inventory = options.get("raw_inventory")
        raw = self.collector.collect(raw_sources=raw_inventory)
        observations = self.normalizer.normalize_all(raw, timestamp=started_at)

        # ------------------------------------------------------------------ detection rules (unsupported/outdated/vulnerable library)
        rule_findings = self.detection_engine.evaluate_many(observations)
        findings.extend(rule_findings)

        # ------------------------------------------------------------------ version matching (CVE / OSV / vendor advisories)
        advisories = self._coerce_advisories(options.get("advisories", []))
        version_matches = self.matcher.match_inventory(observations, advisories)
        for match in self.matcher.affected(version_matches):
            findings.append(
                Finding(
                    finding_id=uuid4().hex,
                    rule_id=match.advisory_id,
                    module_id="vuln_hunter",
                    title=f"Vulnerable version: {match.vendor} {match.installed_version}",
                    description=match.evidence,
                    severity=_severity(match.severity),
                    confidence=Confidence.MEDIUM,
                    status="new",
                    first_seen=started_at,
                    last_seen=started_at,
                    related_observations=[match.observation_id]
                    if match.observation_id
                    else [],
                    explanation=match.evidence,
                    recommended_actions=[
                        "Update to a fixed version.",
                        "Verify the advisory applies to this vendor build.",
                    ],
                    references=[match.advisory_id],
                )
            )

        # ------------------------------------------------------------------ IOC matching (local store; opt-in external enrichment)
        iocs = self._coerce_iocs(options.get("iocs", []))
        for ioc in iocs:
            self.ioc_store.add_ioc(ioc)
        ioc_findings = self._match_iocs(observations)
        findings.extend(ioc_findings)

        # ------------------------------------------------------------------ baseline comparison
        baseline = options.get("baseline")
        baseline_scope = options.get("baseline_scope")
        if baseline is not None:
            baseline = dict(baseline)

            def _scope_obj(value: Any) -> BaselineScope:
                if isinstance(value, BaselineScope):
                    return value
                return BaselineScope(**value) if isinstance(value, dict) else value

            baseline_scope_obj = _scope_obj(baseline.get("scope", {}))
            current_scope = (
                _scope_obj(baseline_scope)
                if baseline_scope is not None
                else baseline_scope_obj
            )

            snap = BaselineSnapshot(
                version=str(baseline.get("version", "v1")),
                scope=baseline_scope_obj,
                created_at=str(baseline.get("created_at", _utc_now())),
                processes=dict(baseline.get("processes") or {}),
                executables=dict(baseline.get("executables") or {}),
                persistence=dict(baseline.get("persistence") or {}),
                network_destinations=dict(baseline.get("network_destinations") or {}),
                applications=dict(baseline.get("applications") or {}),
            )
            if not self.baseline_engine.applies_to(snap, current_scope):
                gaps.append(
                    CollectionGap(
                        resource="baseline",
                        reason="baseline scope does not match this host (OS build / hardware / user / config)",
                    )
                )
            else:
                diff = self.baseline_engine.compare(
                    observations, snap, current_scope=current_scope
                )
                bf = self.baseline_engine.diff_finding(diff, snap)
                if bf is not None:
                    findings.append(bf)

        # ------------------------------------------------------------------ feeds (opt-in; disabled by default)
        feed_stats: dict[str, Any] = {}
        if options.get("enable_feeds"):
            results = self.feed_manager.fetch_all()
            feed_stats = {
                sid: {
                    "advisory_count": len(res.advisories),
                    "stale": res.stale,
                    "error": res.error,
                }
                for sid, res in results.items()
            }
        else:
            feed_stats = {
                sid: {"enabled": False} for sid in self.feed_manager.feed_ids()
            }

        completed_at = _utc_now()
        status = ModuleStatus.SUCCESS
        if gaps:
            status = ModuleStatus.PARTIAL

        return ModuleResult(
            module_id="vuln_hunter",
            module_version=self.describe().get("version", "0.1.0"),
            started_at=started_at,
            completed_at=completed_at,
            status=status,
            observations=observations,
            findings=findings,
            collection_gaps=gaps,
            statistics={
                "observations": len(observations),
                "findings": len(findings),
                "affected_version_matches": len(self.matcher.affected(version_matches)),
                "ioc_matches": len(ioc_findings),
                "feeds": feed_stats,
            },
        )

    # ------------------------------------------------------------------ helpers

    def _coerce_advisories(self, raw: Any) -> list[Advisory]:
        advisories: list[Advisory] = []
        for item in raw or []:
            if isinstance(item, Advisory):
                advisories.append(item)
            elif isinstance(item, dict):
                advisories.append(
                    Advisory(
                        advisory_id=str(
                            item.get("advisory_id", item.get("id", "unknown"))
                        ),
                        vendor=str(item.get("vendor", "unknown")),
                        product=item.get("product"),
                        affected_ranges=list(item.get("affected_ranges") or []),
                        fixed_versions=list(item.get("fixed_versions") or []),
                        severity=str(item.get("severity", "MEDIUM")),
                        references=list(item.get("references") or []),
                    )
                )
        return advisories

    def _coerce_iocs(self, raw: Any) -> list[IOC]:
        iocs: list[IOC] = []
        for item in raw or []:
            if isinstance(item, IOC):
                iocs.append(item)
            elif isinstance(item, dict):
                iocs.append(
                    IOC(
                        ioc_id=str(item.get("ioc_id", item.get("id", "unknown"))),
                        indicator_type=str(item.get("indicator_type", "sha256")),
                        indicator_value=str(
                            item.get("indicator_value", item.get("value", ""))
                        ),
                        source=str(item.get("source", "local")),
                        confidence=str(item.get("confidence", "MEDIUM")),
                        first_seen=str(item.get("first_seen", _utc_now())),
                        last_seen=item.get("last_seen"),
                        expiration=item.get("expiration"),
                        tags=list(item.get("tags") or []),
                    )
                )
        return iocs

    def _match_iocs(self, observations: list[Observation]) -> list[Finding]:
        """Match local IOCs against observation identifiers and attribute values."""
        findings: list[Finding] = []
        now = _utc_now()
        for obs in observations:
            candidates = [obs.object_identifier]
            for value in obs.attributes.values():
                if isinstance(value, str):
                    candidates.append(value)
            for candidate in candidates:
                indicator_type = (
                    "sha256"
                    if _looks_like_hash(candidate)
                    else ("ipv4" if _looks_like_ip(candidate) else "domain")
                )
                matched = self.ioc_store.match(indicator_type, candidate)
                for ioc_match in matched:
                    findings.append(
                        Finding(
                            finding_id=uuid4().hex,
                            rule_id="MAC-IOC-MATCH",
                            module_id="vuln_hunter",
                            title=f"IOC match: {ioc_match.ioc.indicator_value}",
                            description=(
                                f"Observation {obs.observation_id} matched {ioc_match.ioc.indicator_type} "
                                f"IOC from {ioc_match.ioc.source}."
                            ),
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            status="new",
                            first_seen=now,
                            last_seen=now,
                            related_observations=[obs.observation_id],
                            explanation=(
                                "A local threat-indicator match. IOC matches are investigative "
                                "leads, not automatic proof of compromise."
                            ),
                            recommended_actions=[
                                "Correlate with process, persistence, and network evidence.",
                                "Verify the indicator against a second source.",
                            ],
                            references=[ioc_match.ioc.source],
                        )
                    )
        return findings
