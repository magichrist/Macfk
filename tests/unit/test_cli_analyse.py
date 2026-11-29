"""CLI tests for ``macfk analyse <exported file.json>``."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from macfk.cli import EXIT_INVALID, app

runner = CliRunner()

ANALYSIS_KEYS = {
    "schema",
    "analysed_at",
    "source_file",
    "source",
    "assessment",
    "summary",
    "findings",
    "findings_by_rule",
    "entities",
    "timeline",
    "coverage",
}


def _export(tmp_path, *, findings=None, **overrides):
    payload = {
        "module_id": "test_module",
        "module_version": "1.0.0",
        "status": "SUCCESS",
        "overall": "SUCCESS",
        "started_at": "2026-01-01T00:00:00+00:00",
        "completed_at": "2026-01-01T00:00:01+00:00",
        "findings": findings
        if findings is not None
        else [
            {
                "finding_id": "f1",
                "rule_id": "MAC-TEST-001",
                "severity": "HIGH",
                "confidence": "HIGH",
                "status": "new",
                "title": "Test finding",
                "description": "desc",
                "first_seen": "2026-01-01T00:00:00+00:00",
                "last_seen": "2026-01-01T00:00:00+00:00",
                "related_observations": [],
                "evidence_references": [],
                "explanation": "",
                "recommended_actions": ["This guidance must never be shown"],
                "references": [],
            }
        ],
        "evidence": [{"evidence_id": "e1"}],
        "observations": [{"observation_id": "o1"}],
        "collection_gaps": [
            {"resource": "gap1", "reason": "denied", "required_permission": None}
        ],
        "warnings": [],
        "errors": [],
        "statistics": {},
    }
    payload.update(overrides)
    path = tmp_path / "export.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_analyse_human_output(tmp_path) -> None:
    path = _export(tmp_path)
    result = runner.invoke(app, ["analyse", str(path)])
    assert result.exit_code == 0, result.stderr
    assert "Analysis: export.json" in result.stderr
    assert "1 finding(s)" in result.stderr
    assert "priority" in result.stderr
    assert "Test finding" in result.stdout
    assert "Findings" in result.stdout
    assert "Triage queue" not in result.stdout
    assert "Investigation steps" not in result.stdout

    assert "NEXT ACTION" not in result.stdout
    assert "Coverage: INCOMPLETE" in result.stderr
    assert "Collection gaps" in result.stdout
    assert "Absence of findings" in result.stderr


def test_analyse_surface_log_event_facts(tmp_path) -> None:
    """Log findings must show message/process, not a wall of dashes."""
    finding = {
        "finding_id": "f-log",
        "rule_id": "MAC-LOG-TCC_CHANGE",
        "severity": "MEDIUM",
        "confidence": "MEDIUM",
        "status": "new",
        "title": "TCC permission change",
        "description": "TCC change observed for process 'tccd' (PID 627)",
        "first_seen": "2026-01-01T00:00:00+00:00",
        "last_seen": "2026-01-01T00:00:00+00:00",
        "related_observations": ["o-log"],
        "evidence_references": ["log_hunter:unified_log:tcc_change:pid627"],
        "explanation": "",
        "recommended_actions": [],
        "references": [],
    }
    obs = {
        "observation_id": "o-log",
        "object_type": "log_event",
        "object_identifier": "tcc_change:627:2026-01-01T00:00:00+00:00",
        "source": "unified_log",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "attributes": {
            "event_type": "tcc_change",
            "message": "REQUEST: tccd_uid=501 for bundle com.apple.app",
            "process": "tccd",
            "pid": 627,
            "uid": 501,
            "subsystem": "com.apple.TCC",
        },
    }
    path = _export(
        tmp_path,
        findings=[finding],
        observations=[obs],
        statistics={"log_records": 1, "tools_used": ["log"]},
    )
    result = runner.invoke(app, ["analyse", str(path)])
    assert result.exit_code == 0, result.stderr
    assert "REQUEST: tccd_uid=501" in result.stdout
    assert "tccd (627)" in result.stdout
    assert "Key entities (pivots)" in result.stdout
    assert "UID 501" in result.stdout
    assert "Collection statistics" in result.stdout
    assert "log_records" in result.stdout
    assert "unified_log" in result.stdout
    assert "log_hunter:" not in result.stdout
    assert "2026-01-01T00:00:00+00:00" not in result.stdout
    assert "01-01 00:00:00" in result.stdout
    assert "f-log" not in result.stdout
    assert "MAC-LOG" in result.stdout


def test_analyse_json_output(tmp_path) -> None:
    path = _export(tmp_path)
    result = runner.invoke(app, ["analyse", str(path), "--json"])
    assert result.exit_code == 0, result.stderr
    data = json.loads(result.stdout)
    assert set(data) == ANALYSIS_KEYS
    assert data["schema"] == "macfk.analysis.v2"
    assert data["source"]["module_id"] == "test_module"
    assert data["summary"]["total_findings"] == 1
    assert data["assessment"]["priority"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")
    assert "entities" in data and "timeline" in data and "coverage" in data
    assert "recommended_actions" not in data["findings"][0]
    assert "next_actions" not in data["findings"][0]
    assert "This guidance must never be shown" not in result.stdout


def test_analyse_write_flag_writes_complete_raw_json(tmp_path) -> None:
    path = _export(tmp_path)
    out_file = tmp_path / "analysis.json"
    result = runner.invoke(app, ["analyse", str(path), "-w", str(out_file)])
    assert result.exit_code == 0, result.stderr
    raw = out_file.read_bytes()
    assert b"\x1b[" not in raw
    text = raw.decode("utf-8")
    assert not any(c in text for c in "╭╮╰╯├┤│─┬┴┼")
    data = json.loads(raw)
    assert set(data) == ANALYSIS_KEYS
    assert len(data["findings"]) == 1


def test_analyse_tables_show_full_values_without_truncation(tmp_path, monkeypatch) -> None:
    """Table cells show whole paths/hashes — no ellipsis clipping mid-value."""
    monkeypatch.setenv("COLUMNS", "300")
    long_path = "/Users/analyst/Library/Application Support/Vendor/Suspicious/very_long_payload_name.bin"
    long_hash = "a" * 64
    obs = {
        "observation_id": "o-long",
        "object_type": "process",
        "object_identifier": "9999",
        "source": "ps",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "attributes": {
            "process": {
                "pid": 9999,
                "name": "payload",
                "path": long_path,
                "user": "analyst",
                "ppid": 1,
                "args": [],
            },
            "executable": {"path": long_path, "sha256": long_hash, "exists": True},
            "code_signing": {"signed": False},
            "parent": {"pid": 1, "name": "launchd"},
        },
    }
    finding = {**_export_finding(), "related_observations": ["o-long"]}
    path = _export(tmp_path, findings=[finding], observations=[obs])
    result = runner.invoke(app, ["analyse", str(path)])
    assert result.exit_code == 0, result.stderr
    assert long_path in result.stdout, "full path was truncated in the table"
    assert long_hash in result.stdout, "full SHA-256 was truncated in the table"


def _export_finding():
    return {
        "finding_id": "f1",
        "rule_id": "MAC-TEST-001",
        "severity": "HIGH",
        "confidence": "HIGH",
        "status": "new",
        "title": "Test finding",
        "description": "desc",
        "first_seen": "2026-01-01T00:00:00+00:00",
        "last_seen": "2026-01-01T00:00:00+00:00",
        "related_observations": [],
        "evidence_references": [],
        "explanation": "",
        "recommended_actions": [],
        "references": [],
    }


def test_analyse_missing_file(tmp_path) -> None:
    result = runner.invoke(app, ["analyse", str(tmp_path / "nope.json")])
    assert result.exit_code == EXIT_INVALID
    assert "cannot read" in result.stderr


def test_analyse_invalid_json(tmp_path) -> None:
    path = tmp_path / "bad.json"
    path.write_text("not json", encoding="utf-8")
    result = runner.invoke(app, ["analyse", str(path)])
    assert result.exit_code == EXIT_INVALID
    assert "not valid JSON" in result.stderr


def test_analyse_non_export_document(tmp_path) -> None:
    path = tmp_path / "other.json"
    path.write_text('{"hello": "world"}', encoding="utf-8")
    result = runner.invoke(app, ["analyse", str(path)])
    assert result.exit_code == EXIT_INVALID
    assert "not a macfk module-result export" in result.stderr
