"""Tests for the offline snapshot diff engine (synthetic documents only)."""

import copy

import pytest

from core.diff import diff_exports


def _doc(**overrides):
    doc = {
        "module_id": "net_hunter",
        "status": "SUCCESS",
        "overall": "SUCCESS",
        "started_at": "2026-01-01T10:00:00+00:00",
        "completed_at": "2026-01-01T10:00:05+00:00",
        "observations": [],
        "findings": [],
        "evidence": [],
        "collection_gaps": [],
        "errors": [],
        "warnings": [],
        "statistics": {},
    }
    doc.update(overrides)
    return doc


def _obs(identifier, attributes=None, observation_id="random-1", **extra):
    obs = {
        "observation_id": observation_id,
        "module_id": "net_hunter",
        "source": "net_inventory",
        "timestamp": "2026-01-01T10:00:00+00:00",
        "object_type": "network_connection",
        "object_identifier": identifier,
        "attributes": attributes or {"state": "LISTEN"},
        "evidence_reference": None,
    }
    obs.update(extra)
    return obs


def _finding(rule_id, severity="MEDIUM", related=None, title=None):
    return {
        "finding_id": "finding-1",
        "rule_id": rule_id,
        "module_id": "net_hunter",
        "title": title or rule_id,
        "description": "synthetic finding",
        "severity": severity,
        "confidence": "MEDIUM",
        "status": "new",
        "first_seen": "2026-01-01T10:00:00+00:00",
        "related_observations": related or [],
        "evidence_references": [],
    }


def test_identical_exports_report_no_changes() -> None:
    doc = _doc(observations=[_obs("127.0.0.1:80")])
    result = diff_exports(doc, copy.deepcopy(doc))
    assert result["summary"]["unchanged"] is True
    assert result["observations"] == {"added": [], "removed": [], "changed": []}
    assert result["findings"] == {"added": [], "removed": [], "changed": []}


def test_random_observation_ids_do_not_create_false_changes() -> None:
    old = _doc(observations=[_obs("192.168.1.10:443", observation_id="aaa")])
    new = _doc(observations=[_obs("192.168.1.10:443", observation_id="bbb")])
    result = diff_exports(old, new)
    assert result["summary"]["observations"] == {
        "added": 0,
        "removed": 0,
        "changed": 0,
    }
    assert result["summary"]["unchanged"] is True


def test_new_and_removed_observations() -> None:
    old = _doc(observations=[_obs("gone:1234"), _obs("same:80")])
    new = _doc(observations=[_obs("same:80"), _obs("fresh:8080")])
    result = diff_exports(old, new)
    assert [o["object_identifier"] for o in result["observations"]["added"]] == [
        "fresh:8080"
    ]
    assert [o["object_identifier"] for o in result["observations"]["removed"]] == [
        "gone:1234"
    ]
    assert result["observations"]["changed"] == []


def test_attribute_change_detected_but_timestamps_ignored() -> None:
    old = _doc(observations=[_obs("usb:1", {"connected": False, "state": "LISTEN"})])
    new_obs = _obs("usb:1", {"connected": True, "state": "LISTEN"})
    new_obs["timestamp"] = "2026-01-02T11:00:00+00:00"
    result = diff_exports(old, _doc(observations=[new_obs]))
    changed = result["observations"]["changed"]
    assert len(changed) == 1
    assert changed[0]["changes"] == {
        "attributes.connected": {"old": False, "new": True}
    }


def test_raw_attribute_churn_does_not_produce_noisy_diffs() -> None:
    old = _doc(
        observations=[
            _obs("10.0.0.5:22", {"state": "LISTEN", "raw_attributes": {"rssi": "-61"}})
        ]
    )
    new = _doc(
        observations=[
            _obs("10.0.0.5:22", {"state": "LISTEN", "raw_attributes": {"rssi": "-63"}})
        ]
    )
    result = diff_exports(old, new)
    assert result["summary"]["unchanged"] is True
    assert result["observations"]["changed"] == []


def test_observations_without_identifier_use_content_fingerprint() -> None:
    old = _doc(observations=[{"attributes": {"pid": 1, "name": "proc"}}])
    new = _doc(observations=[{"attributes": {"pid": 1, "name": "proc"}}])
    assert diff_exports(old, new)["summary"]["unchanged"] is True
    new2 = _doc(observations=[{"attributes": {"pid": 2, "name": "proc"}}])
    result = diff_exports(old, new2)
    assert len(result["observations"]["added"]) == 1
    assert len(result["observations"]["removed"]) == 1


def test_new_resolved_and_changed_findings() -> None:
    old = _doc(
        observations=[_obs("a:1")],
        findings=[
            _finding("MAC-NET-OLD", related=["a:1"]),
            _finding("MAC-NET-CHANGED", severity="MEDIUM", related=["a:1"]),
        ],
    )
    new = _doc(
        observations=[_obs("a:1")],
        findings=[
            _finding("MAC-NET-NEW", related=["a:1"]),
            _finding("MAC-NET-CHANGED", severity="HIGH", related=["a:1"]),
        ],
    )
    result = diff_exports(old, new)
    assert [f["rule_id"] for f in result["findings"]["added"]] == ["MAC-NET-NEW"]
    assert result["findings"]["added"][0]["assets"] == ["a:1"]
    assert [f["rule_id"] for f in result["findings"]["removed"]] == ["MAC-NET-OLD"]
    changed = result["findings"]["changed"]
    assert len(changed) == 1
    assert changed[0]["changes"]["severity"] == {"old": "MEDIUM", "new": "HIGH"}


def test_finding_related_uuid_churn_is_not_a_change() -> None:
    """Related-observation UUIDs must never appear as a change."""
    old_obs = _obs("10.0.0.5:22", observation_id="uuid-old")
    new_obs = _obs("10.0.0.5:22", observation_id="uuid-new")
    old = _doc(
        observations=[old_obs],
        findings=[_finding("MAC-NET-STABLE", related=["uuid-old"])],
    )
    new = _doc(
        observations=[new_obs],
        findings=[_finding("MAC-NET-STABLE", related=["uuid-new"])],
    )
    result = diff_exports(old, new)
    assert result["summary"]["unchanged"] is True
    assert result["findings"]["changed"] == []
    assert all(
        "related_observations" not in entry.get("changes", {})
        for entry in result["findings"]["changed"]
    )


def test_evidence_added_and_removed() -> None:
    old = _doc(
        evidence=[
            {
                "evidence_id": "e1",
                "sha256": "a" * 64,
                "collected_path": "old.txt",
                "source": "proc_hunter",
                "size": 10,
                "collected_at": "2026-01-01T10:00:00+00:00",
                "collection_method": "ps",
                "tool_version": "1",
            }
        ]
    )
    new = _doc(
        evidence=[
            {
                "evidence_id": "e1",
                "sha256": "b" * 64,
                "collected_path": "new.txt",
                "source": "proc_hunter",
                "size": 12,
                "collected_at": "2026-01-01T11:00:00+00:00",
                "collection_method": "ps",
                "tool_version": "1",
            }
        ]
    )
    result = diff_exports(old, new)
    assert result["evidence"]["added"][0]["evidence_id"] == "e1"
    assert result["evidence"]["removed"][0]["evidence_id"] == "e1"


def test_statistics_deltas_and_coverage_changes() -> None:
    old = _doc(
        statistics={
            "connections": 4,
            "status": "SUCCESS",
            "snapshot_hashes": {"usb_inventory": "old"},
        },
        collection_gaps=[{"resource": "usb_inventory", "reason": "denied"}],
        errors=["old error"],
        warnings=["old warning"],
    )
    new = _doc(
        statistics={
            "connections": 7,
            "status": "PARTIAL",
            "snapshot_hashes": {"usb_inventory": "new"},
        },
        collection_gaps=[],
        errors=["new error"],
        warnings=[],
    )
    result = diff_exports(old, new)
    stats = {s["name"]: s for s in result["statistics"]}
    assert "snapshot_hashes" not in stats
    assert stats["connections"]["delta"] == 3
    assert stats["status"]["old"] == "SUCCESS" and stats["status"]["new"] == "PARTIAL"
    assert [g["resource"] for g in result["collection_gaps"]["removed"]] == [
        "usb_inventory"
    ]
    assert result["errors"] == {"added": ["new error"], "removed": ["old error"]}
    assert result["warnings"] == {"added": [], "removed": ["old warning"]}


def test_status_transition_and_cross_module_note() -> None:
    old = _doc(module_id="device_hunter", status="SUCCESS", overall="SUCCESS")
    new = _doc(module_id="net_hunter", status="PARTIAL", overall="PARTIAL")
    result = diff_exports(old, new, old_source="old.json", new_source="new.json")
    assert result["status"] == {"old": "SUCCESS", "new": "PARTIAL"}
    assert result["source"]["old"] == "old.json"
    assert result["source"]["new"] == "new.json"
    assert any("module" in note.lower() for note in result["notes"])


def test_uuid_and_timestamp_only_differences_are_not_changes() -> None:
    """UUID churn must never be presented as a system change."""
    observation = _obs("10.0.0.5:22", observation_id="uuid-old")
    finding = _finding("MAC-NET-ONE", related=["10.0.0.5:22"])
    old = _doc(
        observations=[observation],
        findings=[finding],
        evidence=[
            {
                "evidence_id": "ev-old",
                "sha256": "c" * 64,
                "collected_path": "a.txt",
                "source": "net_hunter",
                "size": 10,
                "collected_at": "2026-01-01T10:00:00+00:00",
                "collection_method": "netstat",
                "tool_version": "1",
            }
        ],
    )
    new_observation = dict(observation)
    new_observation["observation_id"] = "uuid-new"
    new_observation["timestamp"] = "2026-01-02T11:00:00+00:00"
    new_finding = dict(finding)
    new_finding["finding_id"] = "uuid-new-finding"
    new_finding["first_seen"] = "2026-01-02T11:00:00+00:00"
    new_evidence = {
        "evidence_id": "ev-new",
        "sha256": "c" * 64,
        "collected_path": "a.txt",
        "source": "net_hunter",
        "size": 10,
        "collected_at": "2026-01-02T11:00:00+00:00",
        "collection_method": "netstat",
        "tool_version": "1",
    }
    new = _doc(
        observations=[new_observation], findings=[new_finding], evidence=[new_evidence]
    )
    result = diff_exports(old, new)
    assert result["summary"]["unchanged"] is True
    assert all(
        not result[section][kind]
        for section in ("observations", "findings", "evidence")
        for kind in ("added", "removed", "changed")
    )
    assert any("uuid" in note.lower() for note in result["notes"])


@pytest.mark.parametrize("bad", [None, [], "text", 42])
def test_non_mapping_documents_are_rejected(bad) -> None:
    with pytest.raises(ValueError):
        diff_exports(bad, _doc())
    with pytest.raises(ValueError):
        diff_exports(_doc(), bad)
