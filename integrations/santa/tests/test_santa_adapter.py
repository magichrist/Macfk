"""Tests for the Santa adapter (agent-09).

All santactl interactions are mocked: no real Santa binary is required and
none is ever downloaded or executed.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from integrations.santa.adapter import SantaAdapter, run_command


def _fake_process(returncode: int = 0, stdout: str = "", stderr: str = ""):
    proc = MagicMock()
    proc.returncode = returncode
    proc.stdout = stdout
    proc.stderr = stderr
    return proc


def test_adapter_graceful_when_santa_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shutil.which", lambda name: None)
    monkeypatch.setattr(Path, "exists", lambda self: False)

    adapter = SantaAdapter()
    assert adapter.binary is None
    assert adapter.is_installed() is False
    assert adapter.get_version() is None

    result = adapter.collect()
    assert result["tool"] == "santa"
    assert result["available"] is False
    assert result["version"] is None
    assert result["events"] == []
    assert result["error"] == "santa not installed"
    assert result["license"]["license"] == "Apache-2.0"
    assert result["output_compatibility"]["supported"] is False


def test_version_parsed_from_santactl_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    binary = tmp_path / "santactl"
    binary.write_text("")
    monkeypatch.setattr("shutil.which", lambda name: str(binary))

    output = (
        "Santa system extension: not installed\n"
        "Santa driver: not loaded\n"
        "santactl version: 1.1.2\n"
    )

    def fake_run(cmd: list[str], **kwargs: object):
        assert cmd[0] == str(binary)
        assert cmd[1] in ("version", "--version")
        return _fake_process(0, output, "")

    monkeypatch.setattr("subprocess.run", fake_run)

    adapter = SantaAdapter()
    assert adapter.is_installed() is True
    assert adapter.get_version() == "1.1.2"


def test_collect_never_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    binary = tmp_path / "santactl"
    binary.write_text("")
    monkeypatch.setattr("shutil.which", lambda name: str(binary))
    monkeypatch.setattr(
        "subprocess.run",
        lambda *a, **k: (
            _fake_process(0, "santactl version: 1.1.2\n", "")
            if a[0][1:] == ["version"]
            else _fake_process(1, "", "boom")
        ),
    )

    adapter = SantaAdapter()
    result = adapter.collect()
    assert result["available"] is True
    assert result["version"] == "1.1.2"
    assert result["events"] == []
    assert result["error"] is None


def test_run_command_rejects_unknown_binaries(tmp_path: Path) -> None:
    result = run_command("relative/evil.sh", ["--version"])
    assert result["ok"] is False
    result = run_command("/tmp/definitely-not-santactl-xyz", ["--version"])
    assert result["ok"] is False
    real_bin = tmp_path / "real_santactl"
    real_bin.write_text("")
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("x", 5)):
        result = run_command(str(real_bin), ["--version"])
        assert result["ok"] is False
        assert result["stderr"] == "timeout"
