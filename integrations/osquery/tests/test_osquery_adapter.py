"""Tests for the osquery adapter (agent-09).

All osquery interactions are mocked: no real osquery binary is required and
none is ever downloaded or executed.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from integrations.osquery.adapter import OsqueryAdapter, run_command


def _fake_process(returncode: int = 0, stdout: str = "", stderr: str = "") -> MagicMock:
    proc = MagicMock()
    proc.returncode = returncode
    proc.stdout = stdout
    proc.stderr = stderr
    return proc


def test_adapter_graceful_when_osquery_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shutil.which", lambda name: None)
    monkeypatch.setattr(Path, "exists", lambda self: False)

    adapter = OsqueryAdapter()
    assert adapter.binary is None
    assert adapter.is_installed() is False
    assert adapter.get_version() is None
    result = adapter.collect()
    assert result["tool"] == "osquery"
    assert result["available"] is False
    assert result["version"] is None
    assert result["events"] == []
    assert result["error"] == "osquery not installed"
    # License/output-compatibility checks remain declarative, no network.
    assert result["license"]["license"] == "GPLv2"
    assert result["output_compatibility"]["supported"] is False


def test_version_reported(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    binary = tmp_path / "osqueryi"
    binary.write_text("")
    monkeypatch.setattr("shutil.which", lambda name: str(binary))

    def fake_run(cmd: list[str], **kwargs: object) -> MagicMock:
        assert cmd[0] == str(binary)
        assert cmd[1] == "--version"
        return _fake_process(0, "4.12.0\n", "")

    monkeypatch.setattr("subprocess.run", fake_run)

    adapter = OsqueryAdapter()
    assert adapter.is_installed() is True
    assert adapter.get_version() == "4.12.0"


def test_events_parsed_from_json(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    binary = tmp_path / "osqueryi"
    binary.write_text("")
    monkeypatch.setattr("shutil.which", lambda name: str(binary))

    payload = json.dumps(
        [
            {"pid": 4242, "name": "bash", "path": "/bin/bash"},
            {"pid": 1, "name": "launchd", "path": "/sbin/launchd"},
        ]
    )
    monkeypatch.setattr("subprocess.run", lambda *a, **k: _fake_process(0, payload, ""))

    adapter = OsqueryAdapter()
    events = adapter.collect_events()
    assert len(events) == 2
    assert events[0]["event_type"] == "osquery_process"
    assert events[0]["process_identity"]["pid"] == 4242
    assert events[0]["process_identity"]["name"] == "bash"
    assert events[0]["object_identity"]["path"] == "/bin/bash"
    assert events[0]["event_source"] == "osquery"


def test_output_compatibility_runs_real_query(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    binary = tmp_path / "osqueryi"
    binary.write_text("")
    monkeypatch.setattr("shutil.which", lambda name: str(binary))

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> MagicMock:
        calls.append(cmd)
        return _fake_process(0, '[{"one": 1}]\n', "")

    monkeypatch.setattr("subprocess.run", fake_run)

    adapter = OsqueryAdapter()
    compat = adapter.check_output_compatibility()
    assert compat["supported"] is True
    assert compat["format"] == "json"
    # A real query was executed.
    assert any(cmd[1:] == ["--json", "SELECT 1 AS one;"] for cmd in calls)


def test_collect_events_returns_empty_on_query_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    binary = tmp_path / "osqueryi"
    binary.write_text("")
    monkeypatch.setattr("shutil.which", lambda name: str(binary))
    monkeypatch.setattr(
        "subprocess.run", lambda *a, **k: _fake_process(1, "", "no such table")
    )

    adapter = OsqueryAdapter()
    assert adapter.collect_events() == []


def test_run_command_rejects_unknown_binaries(tmp_path: Path) -> None:
    # Relative paths are never executed.
    result = run_command("relative/evil.sh", ["--version"])
    assert result["ok"] is False
    # Nonexistent absolute paths are never executed.
    result = run_command("/tmp/definitely-not-a-macsoq-binary-xyz", ["--version"])
    assert result["ok"] is False
    # A timeout still degrades gracefully (file exists so subprocess.run is reached).
    real_bin = tmp_path / "real_osqueryi"
    real_bin.write_text("")
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("x", 5)):
        result = run_command(str(real_bin), ["--version"])
        assert result["ok"] is False
        assert result["stderr"] == "timeout"


def test_collect_never_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    binary = tmp_path / "osqueryi"
    binary.write_text("")
    monkeypatch.setattr("shutil.which", lambda name: str(binary))
    monkeypatch.setattr(
        "subprocess.run",
        lambda *a, **k: (
            _fake_process(0, "4.0.0\n", "")
            if a[0][1:] == ["--version"]
            else _fake_process(1, "", "boom")
        ),
    )

    adapter = OsqueryAdapter()
    result = adapter.collect()
    assert result["available"] is True
    assert result["version"] == "4.0.0"
    assert result["events"] == []
    assert result["error"] is None
