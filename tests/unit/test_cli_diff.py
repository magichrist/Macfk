"""CLI tests for ``macfk diff OLD NEW`` (synthetic exports only)."""

import json

import pytest
from typer.testing import CliRunner

from macfk.cli import app

runner = CliRunner()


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


def _obs(oid, ident, state):
    return {
        "observation_id": oid,
        "module_id": "net_hunter",
        "source": "net_inventory",
        "timestamp": "2026-01-01T10:00:00+00:00",
        "object_type": "network_connection",
        "object_identifier": ident,
        "attributes": {"state": state, "pid": 412},
        "evidence_reference": None,
    }


def _finding(fid, related, severity="MEDIUM"):
    return {
        "finding_id": fid,
        "rule_id": "MAC-NET-UNKNOWN_LISTENER",
        "module_id": "net_hunter",
        "title": "Unknown listener",
        "description": "synthetic",
        "severity": severity,
        "confidence": "MEDIUM",
        "status": "new",
        "first_seen": "2026-01-01T10:00:00+00:00",
        "related_observations": related,
        "evidence_references": [],
        "explanation": "An unexpected listener appeared",
        "recommended_actions": ["Confirm the owning team"],
        "references": [],
    }


def _write(path, doc):
    path.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
    return str(path)


@pytest.fixture
def exports(tmp_path):
    old = _write(
        tmp_path / "001.json",
        _doc(
            observations=[_obs("uuid-a", "10.0.0.5:22", "LISTEN")],
            findings=[_finding("f-old", ["uuid-a"])],
            statistics={"connections": 2},
        ),
    )
    new = _write(
        tmp_path / "002.json",
        _doc(
            status="PARTIAL",
            overall="PARTIAL",
            observations=[
                _obs("uuid-b", "10.0.0.5:22", "ESTABLISHED"),
                _obs("uuid-c", "10.0.0.9:443", "LISTEN"),
            ],
            findings=[_finding("f-new", ["uuid-b"], "HIGH")],
            statistics={"connections": 3},
            collection_gaps=[
                {"resource": "net_inventory", "reason": "tool unavailable"}
            ],
        ),
    )
    return old, new


def test_diff_human_output_is_asset_and_intel_focused(exports) -> None:
    old, new = exports
    result = runner.invoke(app, ["diff", old, new])
    assert result.exit_code == 0, result.stderr
    stdout = result.stdout
    for expected in (
        "Assets added / removed",
        "10.0.0.9:443",
        "Changed assets",
        "state: LISTEN → ESTABLISHED",
        "Findings — opened / changed / closed",
        "Key assets / pivots",
        "What to do next",
        "Coverage and health changes",
    ):
        assert expected in stdout, expected
    assert "1 asset(s) added" in result.stderr
    assert "uuid-a" not in stdout, "raw UUID churn must not be shown"


def test_diff_uuid_only_changes_report_no_differences(tmp_path) -> None:
    old = _write(
        tmp_path / "a.json",
        _doc(
            observations=[_obs("uuid-a", "10.0.0.5:22", "LISTEN")],
            findings=[_finding("f-a", ["uuid-a"])],
        ),
    )
    new_obs = dict(_obs("uuid-a", "10.0.0.5:22", "LISTEN"))
    new_obs["timestamp"] = "2026-01-02T11:00:00+00:00"
    new_obs["observation_id"] = "uuid-b"
    new = _write(
        tmp_path / "b.json",
        _doc(
            observations=[new_obs],
            findings=[_finding("f-b", ["uuid-b"])],
        ),
    )
    result = runner.invoke(app, ["diff", old, new])
    assert result.exit_code == 0, result.stderr
    assert "No asset, finding, or coverage changes detected" in result.stderr
    assert "Assets added / removed" not in result.stdout


def test_diff_json_is_pure_stdout_before_or_after_subcommand(exports) -> None:
    old, new = exports
    for args in (["--json", "diff", old, new], ["diff", old, new, "--json"]):
        result = runner.invoke(app, args)
        assert result.exit_code == 0, result.stderr
        assert result.stderr.strip() == ""
        payload = json.loads(result.stdout)
        assert payload["summary"]["observations"]["added"] == 1
        assert payload["summary"]["findings"]["changed"] == 1
        assert payload["status"] == {"old": "SUCCESS", "new": "PARTIAL"}
        assert any("uuid" in note.lower() for note in payload["notes"])


def test_diff_write_json_atomically(exports, tmp_path) -> None:
    old, new = exports
    target = tmp_path / "changes.json"
    result = runner.invoke(app, ["diff", old, new, "-w", str(target)])
    assert result.exit_code == 0, result.stderr
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["source"]["old"] == old
    assert payload["summary"]["observations"]["changed"] == 1


@pytest.mark.parametrize("content", [None, "not json", "[]", '{"hello": "world"}'])
def test_diff_rejects_invalid_input(tmp_path, content) -> None:
    bad = tmp_path / "bad.json"
    good = _write(tmp_path / "good.json", _doc())
    if content is not None:
        bad.write_text(content, encoding="utf-8")
    result = runner.invoke(app, ["diff", str(bad), good])
    assert result.exit_code == 2
    assert "old run" in result.stderr.lower()


def test_diff_cross_module_exports_are_allowed(tmp_path) -> None:
    old = _write(tmp_path / "device.json", _doc(module_id="device_hunter"))
    new = _write(tmp_path / "net.json", _doc(module_id="net_hunter"))
    result = runner.invoke(app, ["diff", old, new, "--json"])
    assert result.exit_code == 0, result.stderr
    payload = json.loads(result.stdout)
    assert any("different modules" in note.lower() for note in payload["notes"])
