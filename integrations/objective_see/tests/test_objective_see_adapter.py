"""Tests for the Objective-See adapter (agent-09).

All tool interactions are mocked: no real Objective-See binary is required and
none is ever downloaded or executed.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import integrations.objective_see.adapter as adapter_module
from integrations.objective_see.adapter import ObjectiveSeeAdapter, run_command


def _fake_process(returncode: int = 0, stdout: str = "", stderr: str = ""):
    proc = MagicMock()
    proc.returncode = returncode
    proc.stdout = stdout
    proc.stderr = stderr
    return proc


def test_adapter_graceful_when_no_tool_installed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: None)
    monkeypatch.setattr(Path, "exists", lambda self: False)

    adapter = ObjectiveSeeAdapter()
    assert adapter.tools == []
    assert adapter.is_installed() is False
    assert adapter.get_version() is None

    result = adapter.collect()
    assert result["tool"] == "objective_see"
    assert result["available"] is False
    assert result["version"] is None
    assert result["events"] == []
    assert result["error"] == "no Objective-See tool installed"
    assert result["license"]["compatible"] is False
    assert result["output_compatibility"]["supported"] is False


def test_adapter_detects_cli_tool(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    binary = tmp_path / "knockknock"
    binary.write_text("")
    monkeypatch.setattr(
        "shutil.which", lambda name: str(binary) if name == "knockknock" else None
    )

    adapter = ObjectiveSeeAdapter()
    assert adapter.is_installed() is True
    assert adapter.tools[0]["name"] == "knockknock"


def test_adapter_detects_app_bundle_and_version(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    app = tmp_path / "KnockKnock.app"
    (app / "Contents").mkdir(parents=True)
    (app / "Contents" / "Info.plist").write_text("")
    monkeypatch.setattr("shutil.which", lambda name: None)
    monkeypatch.setattr(adapter_module, "APP_PATHS", [str(app)])

    def fake_run(cmd: list[str], **kwargs: object):
        assert cmd[0] == "/usr/bin/defaults"
        assert "CFBundleShortVersionString" in cmd
        return _fake_process(0, "1.5.3\n", "")

    monkeypatch.setattr("subprocess.run", fake_run)

    adapter = ObjectiveSeeAdapter()
    assert adapter.is_installed() is True
    assert adapter.get_version() == "1.5.3"


def test_collect_never_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    app = tmp_path / "BlockBlock.app"
    (app / "Contents").mkdir(parents=True)
    (app / "Contents" / "Info.plist").write_text("")
    monkeypatch.setattr("shutil.which", lambda name: None)
    monkeypatch.setattr(adapter_module, "APP_PATHS", [str(app)])
    monkeypatch.setattr(
        "subprocess.run",
        lambda *a, **k: _fake_process(0, "2.0.1\n", ""),
    )

    adapter = ObjectiveSeeAdapter()
    result = adapter.collect()
    assert result["available"] is True
    assert result["version"] == "2.0.1"
    assert result["events"] == []
    assert result["error"] is None


def test_run_command_rejects_unknown_binaries(tmp_path: Path) -> None:
    result = run_command("relative/evil.sh", ["--version"])
    assert result["ok"] is False
    result = run_command("/tmp/definitely-not-knockknock-xyz", ["--version"])
    assert result["ok"] is False
    real_bin = tmp_path / "real_knockknock"
    real_bin.write_text("")
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("x", 5)):
        result = run_command(str(real_bin), ["--version"])
        assert result["ok"] is False
        assert result["stderr"] == "timeout"
