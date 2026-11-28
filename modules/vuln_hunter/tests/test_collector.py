"""Tests for VulnHunter inventory collection (T-07-01).

Synthetic fixtures only; no live Mac, no subprocess to host tools.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from modules.vuln_hunter.collector import InventoryCollector, run_command_array


def test_collect_returns_injected_fixtures_as_is():
    raw = {
        "applications": [
            {
                "name": "Safari",
                "version": "18.0",
                "vendor": "Apple",
                "bundle_id": "com.apple.Safari",
                "path": "/Applications/Safari.app",
            },
        ],
        "browsers": [],
        "packages": [],
        "homebrew": [],
        "dev_dependencies": [],
        "libraries": [],
    }
    collector = InventoryCollector()
    result = collector.collect(raw_sources=raw)
    assert result["applications"][0]["name"] == "Safari"
    assert result["browsers"] == []
    assert set(result) == {
        "applications",
        "browsers",
        "packages",
        "homebrew",
        "dev_dependencies",
        "libraries",
    }


def test_collect_no_raw_sources_returns_all_buckets():
    collector = InventoryCollector()
    result = collector.collect()
    assert set(result) == {
        "applications",
        "browsers",
        "packages",
        "homebrew",
        "dev_dependencies",
        "libraries",
    }
    assert all(isinstance(value, list) for value in result.values())


def test_collect_mutates_neither_input():
    raw = {"applications": [{"name": "App"}]}
    before = [dict(r) for r in raw["applications"]]
    InventoryCollector().collect(raw_sources=raw)
    assert raw["applications"] == before


def test_run_command_array_rejects_non_absolute_executable():
    result = run_command_array(["relative/evil.sh", "--version"])
    assert result["ok"] is False
    assert result["returncode"] == -1


def test_run_command_array_rejects_missing_executable(tmp_path: Path):
    missing = tmp_path / "does-not-exist"
    result = run_command_array([str(missing), "--version"])
    assert result["ok"] is False
    assert "not validated" in result["stderr"] or "disappeared" in result["stderr"]


def test_run_command_array_times_out(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    real = tmp_path / "real_tool"
    real.write_text("")
    import subprocess

    def fake_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd[0], 5)

    monkeypatch.setattr("subprocess.run", fake_run)
    result = run_command_array([str(real), "--version"], timeout=1)
    assert result["ok"] is False
    assert result["stderr"] == "timeout"


def test_homebrew_empty_when_brew_missing(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("shutil.which", lambda name: None)
    assert InventoryCollector()._collect_homebrew() == []


def test_packages_empty_when_pip_missing(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("shutil.which", lambda name: None)
    assert InventoryCollector()._collect_packages() == []
