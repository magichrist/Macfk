"""Synthetic fixture integrity (T-07-08).

Fixtures are synthetic, offline data used by VulnHunter tests. This test only
confirms they load and have the expected shape; it never touches a live host or
live feed.
"""

from __future__ import annotations

import json
from pathlib import Path

from core.baselines.engine import BaselineScope, BaselineSnapshot
from core.threat_intel.ioc_store import IOC
from core.threat_intel.version_matcher import Advisory

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_feed_advisories_load_and_coerce():
    data = _load("feed_advisories.json")
    assert len(data["advisories"]) == 3
    advisories = [Advisory(**a) for a in data["advisories"]]
    assert advisories[0].advisory_id == "CVE-2024-SYNTH-001"
    assert advisories[1].affected_ranges == ["<1.21.3"]


def test_iocs_load_and_coerce():
    data = _load("iocs.json")
    assert len(data["iocs"]) == 3
    iocs = [IOC(**i) for i in data["iocs"]]
    assert iocs[0].indicator_type == "sha256"
    assert iocs[2].expiration is not None  # expired fixture


def test_baseline_loads_scoped_not_universal():
    data = _load("baseline.json")
    scope = BaselineScope(**data["scope"])
    assert scope.os_build == "23A100"
    assert scope.hardware == "arm64"
    snap = BaselineSnapshot(
        version=data["version"],
        scope=scope,
        created_at=data["created_at"],
        processes=data["processes"],
        executables=data["executables"],
        persistence=data["persistence"],
        network_destinations=data["network_destinations"],
        applications=data["applications"],
    )
    assert snap.version == "v1"


def test_correlation_case_loads():
    data = _load("correlation_case.json")
    assert len(data["observations"]) == 4
    types = {o["object_type"] for o in data["observations"]}
    assert types == {"executable", "signature", "persistence", "process_execution"}
