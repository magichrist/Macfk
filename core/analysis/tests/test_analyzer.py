"""Tests for the pure export analyser."""

from __future__ import annotations

import pytest

from core.analysis import RISK_LEVELS, SEVERITY_POINTS, analyse_export

FIXED_TIME = "2026-01-01T00:00:00+00:00"


def _finding(fid: str, severity: str, confidence: str = "HIGH", **extra):
    return {
        "finding_id": fid,
        "rule_id": "MAC-TEST-001",
        "severity": severity,
        "confidence": confidence,
        "status": "new",
        "title": f"Finding {fid}",
        **extra,
    }


def _payload(findings, **overrides):
    payload = {
        "module_id": "test_module",
        "module_version": "1.0.0",
        "status": "SUCCESS",
        "overall": "SUCCESS",
        "started_at": FIXED_TIME,
        "completed_at": FIXED_TIME,
        "findings": findings,
        "evidence": [{"evidence_id": "e1"}],
        "observations": [{"observation_id": "o1"}],
        "collection_gaps": [
            {"resource": "gap1", "reason": "denied", "required_permission": None}
        ],
        "warnings": ["warn"],
        "errors": ["err"],
        "statistics": {"tools_used": ["ps"]},
    }
    payload.update(overrides)
    return payload


def test_analyse_export_schema_and_counts():
    result = analyse_export(
        _payload([_finding("1", "CRITICAL"), _finding("2", "MEDIUM", "LOW")]),
        source_file="/tmp/x.json",
        analysed_at=FIXED_TIME,
    )
    assert result["schema"] == "macfk.analysis.v2"
    assert result["source_file"] == "/tmp/x.json"
    assert result["analysed_at"] == FIXED_TIME
    assert result["source"]["module_id"] == "test_module"

    summary = result["summary"]
    assert summary["total_findings"] == 2
    assert summary["severity_counts"]["CRITICAL"] == 1
    assert summary["severity_counts"]["MEDIUM"] == 1
    assert summary["severity_counts"]["INFO"] == 0
    assert summary["evidence_count"] == 1
    assert summary["observation_count"] == 1
    assert summary["collection_gap_count"] == 1
    assert summary["error_count"] == 1
    assert summary["warning_count"] == 1

    # CRITICAL/HIGH: 40, MEDIUM/LOW: 12*0.5=6 -> 46
    assert result["assessment"]["score"] == 46
    assert result["assessment"]["priority"] == "MEDIUM"
    assert "collection incomplete" in " ".join(result["assessment"]["reasons"])


def test_risk_levels_from_score():
    assert RISK_LEVELS["CRITICAL"] == 80
    assert RISK_LEVELS["HIGH"] == 60
    assert SEVERITY_POINTS["CRITICAL"] == 40


def test_findings_are_ranked_by_severity_then_confidence():
    result = analyse_export(
        _payload(
            [
                _finding("low", "LOW", "HIGH"),
                _finding("crit", "CRITICAL", "LOW"),
                _finding("high", "HIGH", "HIGH"),
            ]
        )
    )
    assert [f["finding_id"] for f in result["findings"]] == ["crit", "high", "low"]


def test_findings_grouped_by_rule():
    result = analyse_export(
        _payload(
            [
                {**_finding("a", "LOW"), "rule_id": "R1"},
                {**_finding("b", "HIGH"), "rule_id": "R1"},
                {**_finding("c", "MEDIUM"), "rule_id": "R2"},
            ]
        )
    )
    by_rule = {g["rule_id"]: g for g in result["findings_by_rule"]}
    assert by_rule["R1"]["count"] == 2
    assert by_rule["R1"]["max_severity"] == "HIGH"
    assert by_rule["R2"]["count"] == 1


def test_enum_like_severity_and_confidence_dicts_are_supported():
    result = analyse_export(
        _payload(
            [
                {
                    **_finding("a", "IGNORED"),
                    "severity": {"value": "HIGH"},
                    "confidence": {"value": "MEDIUM"},
                }
            ]
        )
    )
    assert result["summary"]["severity_counts"]["HIGH"] == 1
    assert result["assessment"]["score"] == round(25 * 0.75)


def test_empty_and_malformed_fields_are_tolerated():
    result = analyse_export(
        {
            "findings": [None, "not a dict", {"severity": None, "confidence": None}],
            "evidence": None,
            "observations": None,
            "collection_gaps": [None],
            "errors": None,
            "warnings": None,
        }
    )
    assert result["summary"]["total_findings"] == 1
    assert result["assessment"]["score"] == 0
    assert result["assessment"]["priority"] == "NONE"
    assert result["summary"]["collection_gap_count"] == 0
    assert result["findings_by_rule"][0]["rule_id"] == "UNKNOWN"


def test_findings_enriched_with_evidence_entities_and_timeline():
    obs = {
        "observation_id": "o1",
        "object_type": "process",
        "object_identifier": "4242",
        "source": "ps",
        "timestamp": FIXED_TIME,
        "attributes": {
            "process": {
                "pid": 4242,
                "name": "suspicious",
                "path": "/tmp/suspicious",
                "user": "bob",
                "ppid": 1,
                "args": ["--flag"],
            },
            "executable": {"path": "/tmp/suspicious", "sha256": "abc123", "exists": True},
            "code_signing": {"signed": False},
            "parent": {"pid": 1, "name": "launchd"},
        },
    }
    finding = {
        **_finding("f1", "HIGH"),
        "related_observations": ["o1"],
        "recommended_actions": ["Investigate the binary"],
    }
    result = analyse_export(_payload([finding], observations=[obs]))

    enriched = result["findings"][0]
    supporting = enriched["supporting_observations"][0]
    assert supporting["path"] == "/tmp/suspicious"
    assert supporting["signed"] is False
    assert enriched["entities"]["processes"][0]["pid"] == 4242
    assert enriched["entities"]["files"][0]["path"] == "/tmp/suspicious"
    assert enriched["entities"]["hashes"] == ["abc123"]
    assert "unsigned artifact" in enriched["triage_reasons"]
    assert "recommended_actions" not in enriched
    assert "next_actions" not in enriched

    assert result["entities"]["processes"]["count"] == 1
    assert result["entities"]["users"]["items"] == ["bob"]
    assert any(e["type"] == "observation" for e in result["timeline"]["events"])
    assert result["coverage"]["statistics"] == {"tools_used": ["ps"]}
    assert "Absence of findings" in result["coverage"]["interpretation"]


def test_log_event_facts_are_extracted_and_pivotable():
    """Unified Log observations must expose message/process/user/pid."""
    obs = {
        "observation_id": "o-log",
        "object_type": "log_event",
        "object_identifier": "tcc_change:627:2026-01-01T00:00:00+00:00",
        "source": "unified_log",
        "timestamp": FIXED_TIME,
        "attributes": {
            "event_type": "tcc_change",
            "message": "REQUEST: tccd_uid=501 for bundle com.apple.app",
            "process": "tccd",
            "pid": 627,
            "uid": 501,
            "subsystem": "com.apple.TCC",
            "category": "access",
            "process_identity": {"name": "tccd", "pid": 627},
            "user_identity": {"uid": 501},
            "object_identity": {"subsystem": "com.apple.TCC"},
        },
    }
    finding = {
        **_finding("f-log", "MEDIUM"),
        "related_observations": ["o-log"],
        "description": "TCC change observed for tccd (PID 627)",
    }
    result = analyse_export(_payload([finding], observations=[obs]))

    supporting = result["findings"][0]["supporting_observations"][0]
    assert supporting["event_type"] == "tcc_change"
    assert supporting["process_name"] == "tccd"
    assert supporting["pid"] == 627
    assert supporting["message"].startswith("REQUEST:")
    assert supporting["subsystem"] == "com.apple.TCC"
    assert supporting["uid"] == 501

    processes = result["entities"]["processes"]["items"]
    assert any(p["name"] == "tccd" and p["pid"] == 627 for p in processes)
    assert "UID 501" in result["entities"]["users"]["items"]

    event = [e for e in result["timeline"]["events"] if e["type"] == "observation"][0]
    assert event["detail"].startswith("REQUEST:")
    assert event["actor"] == "tccd"


def test_deterministic_given_same_inputs():
    payload = _payload([_finding("1", "HIGH"), _finding("2", "LOW")])
    a = analyse_export(payload, source_file="x", analysed_at=FIXED_TIME)
    b = analyse_export(payload, source_file="x", analysed_at=FIXED_TIME)
    assert a == b
