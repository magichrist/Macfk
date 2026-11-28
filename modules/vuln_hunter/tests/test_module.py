"""VulnHunter module wiring (T-07-08).

Tests the SecurityModule implementation: describe + async run wires the
collector, normalizer, version matcher, IOC store, baseline engine, and
detection rules into a schema-valid ModuleResult. Synthetic fixtures only.
"""

from __future__ import annotations

import asyncio

from core.baselines.engine import BaselineEngine, BaselineScope
from core.contracts import ModuleResult, Observation
from core.threat_intel.ioc_store import IOC
from core.threat_intel.version_matcher import Advisory
from modules.vuln_hunter.module import VulnHunterModule


def _run(options: dict) -> any:
    return asyncio.run(VulnHunterModule().run({}, options))


def _obs(
    observation_id: str,
    object_type: str,
    attributes: dict,
    identifier: str | None = None,
) -> Observation:
    return Observation(
        observation_id=observation_id,
        module_id="vuln_hunter",
        source="test",
        timestamp="2026-01-01T00:00:00+00:00",
        object_type=object_type,
        object_identifier=identifier or observation_id,
        attributes=attributes,
    )


def test_describe_returns_manifest():
    module = VulnHunterModule()
    desc = module.describe()
    assert desc["id"] == "vuln_hunter"
    assert desc["name"] == "VulnHunter"
    assert desc["execution"]["read_only"] is True


def test_run_produces_module_result_from_raw_inventory():
    result = _run(
        {
            "raw_inventory": {
                "applications": [
                    {
                        "name": "Safari",
                        "version": "18.0",
                        "vendor": "Apple",
                        "bundle_id": "com.apple.Safari",
                        "supported": True,
                    }
                ]
            }
        }
    )
    assert isinstance(result, ModuleResult)
    assert result.module_id == "vuln_hunter"
    assert result.status.value == "SUCCESS"
    assert len(result.observations) == 1
    assert result.observations[0].object_type == "application"
    assert result.statistics["observations"] == 1


def test_run_detection_rule_fires_unsupported_software():
    result = _run(
        {
            "raw_inventory": {
                "applications": [
                    {
                        "name": "OldApp",
                        "version": "1.0",
                        "vendor": "ExampleVendor",
                        "bundle_id": "com.example.oldapp",
                        "supported": False,
                    }
                ]
            }
        }
    )
    rule_ids = {f.rule_id for f in result.findings}
    assert "MAC-VULN-001" in rule_ids


def test_run_version_matching_affected():
    advisory = Advisory(
        advisory_id="CVE-TEST-001",
        vendor="ExampleVendor",
        product="ExampleApp",
        affected_ranges=[">=1.0,<2.0"],
        severity="HIGH",
    )
    result = _run(
        {
            "advisories": [advisory],
            "raw_inventory": {
                "applications": [
                    {
                        "name": "ExampleApp",
                        "version": "1.5",
                        "vendor": "ExampleVendor",
                        "bundle_id": "com.example.app",
                    }
                ]
            },
        }
    )
    rule_ids = {f.rule_id for f in result.findings}
    assert "CVE-TEST-001" in rule_ids
    assert result.statistics["affected_version_matches"] >= 1


def test_run_older_looking_version_not_assumed_vulnerable():
    advisory = Advisory(
        advisory_id="CVE-TEST-002",
        vendor="ExampleVendor",
        product="ExampleApp",
        affected_ranges=[">=1.0,<2.0"],
        severity="HIGH",
    )
    result = _run(
        {
            "advisories": [advisory],
            "raw_inventory": {
                "applications": [
                    {
                        "name": "ExampleApp",
                        "version": "9.9.9",
                        "vendor": "ExampleVendor",
                        "bundle_id": "com.example.app",
                    }
                ]
            },
        }
    )
    assert "CVE-TEST-002" not in {f.rule_id for f in result.findings}


def test_run_ioc_match_produces_finding():
    ioc = IOC(
        ioc_id="ioc-1",
        indicator_type="sha256",
        indicator_value="aa" * 32,
        source="local",
        confidence="HIGH",
        first_seen="2026-01-01T00:00:00+00:00",
    )
    result = _run(
        {
            "iocs": [ioc],
            "raw_inventory": {
                "libraries": [
                    {
                        "name": "libx.dylib",
                        "version": "1.0",
                        "path": "aa" * 32,
                        "source": "library_inventory",
                    }
                ]
            },
        }
    )
    assert "MAC-IOC-MATCH" in {f.rule_id for f in result.findings}
    assert result.statistics["ioc_matches"] >= 1


def test_run_baseline_drift_produces_finding():
    scope = BaselineScope(os_build="23A100", hardware="arm64", user="alice")
    baseline = BaselineEngine().create_snapshot(
        [_obs("p1", "process", {"path": "/usr/bin/mdworker"})],
        scope,
        version="v1",
    )
    result = _run(
        {
            "baseline": {
                "version": baseline.version,
                "scope": {
                    "os_build": baseline.scope.os_build,
                    "hardware": baseline.scope.hardware,
                    "user": baseline.scope.user,
                    "config": {},
                },
                "created_at": baseline.created_at,
                "processes": baseline.processes,
                "executables": {},
                "persistence": {},
                "network_destinations": {},
                "applications": {},
            },
            "baseline_scope": {
                "os_build": "23A100",
                "hardware": "arm64",
                "user": "alice",
                "config": {},
            },
            "raw_inventory": {
                "processes": [
                    {
                        "name": "UnknownProcess",
                        "path": "/usr/bin/UnknownProcess",
                        "user": "root",
                    }
                ]
            },
        }
    )
    assert any("Baseline drift detected" in f.title for f in result.findings)


def test_run_baseline_scope_mismatch_is_a_gap_not_universal():
    result = _run(
        {
            "baseline": {
                "version": "v1",
                "scope": {
                    "os_build": "23A100",
                    "hardware": "arm64",
                    "user": "alice",
                    "config": {},
                },
                "created_at": "2026-01-01T00:00:00+00:00",
                "processes": {},
                "executables": {},
                "persistence": {},
                "network_destinations": {},
                "applications": {},
            },
            "baseline_scope": {
                "os_build": "23A200",
                "hardware": "arm64",
                "user": "alice",
                "config": {},
            },
            "raw_inventory": {"processes": []},
        }
    )
    assert any(g.resource == "baseline" for g in result.collection_gaps)
    assert result.status.value == "PARTIAL"


def test_run_feeds_opt_in_disabled_by_default():
    result = _run({"raw_inventory": {"applications": []}})
    assert result.statistics["feeds"]["nvd"]["enabled"] is False
