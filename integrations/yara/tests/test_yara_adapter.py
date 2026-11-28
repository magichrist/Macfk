"""Tests for the YARA adapter (T-05-03).

YARA is optional; these tests never require the ``yara`` binding or binary to
be installed. The ``yara`` module is faked via ``sys.modules``.
"""

from __future__ import annotations

import sys
from pathlib import Path

from integrations.yara.adapter import YaraAdapter

RULES_DIR = Path(__file__).resolve().parents[3] / "rules" / "malware" / "yara"


class FakeMatch:
    def __init__(self, rule, tags, meta):
        self.rule = rule
        self.tags = list(tags)
        self.meta = dict(meta)


class FakeYara:
    def __init__(self, matches=None, compile_error=None, match_error=None):
        self.matches = matches or []
        self.compile_error = compile_error
        self.match_error = match_error
        self.compiled = False

    def compile(self, sources=None, filepath=None):
        if self.compile_error:
            raise self.compile_error
        self.compiled = True
        return self

    def match(self, path):
        if self.match_error:
            raise self.match_error
        return list(self.matches)


def _install_fake_yara(monkeypatch, matches=None, compile_error=None, match_error=None):
    fake = FakeYara(
        matches=matches, compile_error=compile_error, match_error=match_error
    )
    monkeypatch.setitem(sys.modules, "yara", fake)
    # Clear any cached attribute on the adapter module.

    return fake


def test_not_installed_when_yara_missing(monkeypatch, tmp_path) -> None:
    # Ensure neither the module nor the binary is present.
    monkeypatch.delitem(sys.modules, "yara", raising=False)
    import integrations.yara.adapter as adapter_mod

    adapter_mod.YaraAdapter  # noqa: B018
    adapter = YaraAdapter(rules_dir=tmp_path / "rules" / "yara")
    assert adapter.is_installed() is False
    assert adapter.get_version() is None
    result = adapter.scan_file(tmp_path / "any.bin")
    assert result["scanned"] is False
    assert result["error"] is not None
    assert result["matches"] == []


def test_scan_file_returns_matches(monkeypatch, tmp_path) -> None:
    target = tmp_path / "sample.bin"
    target.write_bytes(b"benign content")
    _install_fake_yara(
        monkeypatch,
        matches=[
            FakeMatch(
                "MacOS_Adware_Installer_Sample", ["trojan"], {"reference": "example"}
            )
        ],
    )
    adapter = YaraAdapter(rules_dir=RULES_DIR)
    assert adapter.is_installed() is True
    result = adapter.scan_file(target)
    assert result["scanned"] is True
    assert result["error"] is None
    assert len(result["matches"]) == 1
    assert result["matches"][0]["rule"] == "MacOS_Adware_Installer_Sample"
    assert result["matches"][0]["tags"] == ["trojan"]


def test_malformed_yara_rule_is_reported_not_crash(monkeypatch, tmp_path) -> None:
    target = tmp_path / "sample.bin"
    target.write_bytes(b"x")
    _install_fake_yara(monkeypatch, compile_error=ValueError("bad rule syntax"))
    adapter = YaraAdapter(rules_dir=RULES_DIR)
    result = adapter.scan_file(target)
    assert result["scanned"] is False
    assert "bad rule syntax" in result["error"]
    assert result["matches"] == []


def test_scan_error_is_reported_not_crash(monkeypatch, tmp_path) -> None:
    target = tmp_path / "sample.bin"
    target.write_bytes(b"x")
    _install_fake_yara(monkeypatch, match_error=RuntimeError("scan failed"))
    adapter = YaraAdapter(rules_dir=RULES_DIR)
    result = adapter.scan_file(target)
    assert result["scanned"] is False
    assert "scan failed" in result["error"]


def test_no_rule_files_reported_gracefully(monkeypatch, tmp_path) -> None:
    _install_fake_yara(monkeypatch)
    target = tmp_path / "any.bin"
    target.write_bytes(b"x")
    adapter = YaraAdapter(rules_dir=tmp_path / "empty_rules")
    result = adapter.scan_file(target)
    assert result["scanned"] is False
    assert "no YARA rule files" in result["error"]


def test_version_and_license(monkeypatch) -> None:
    _install_fake_yara(monkeypatch, matches=[])

    # Monkeypatch the imported yara binding's __version__.
    import sys as _sys

    _sys.modules["yara"].__version__ = "4.2.3"
    adapter = YaraAdapter(rules_dir=RULES_DIR)
    assert adapter.get_version() == "4.2.3"
    license_info = adapter.check_license()
    assert license_info["compatible"] is True
    comp = adapter.check_output_compatibility()
    assert comp["supported"] is True


def test_collect_summary(monkeypatch) -> None:
    _install_fake_yara(monkeypatch, matches=[])
    adapter = YaraAdapter(rules_dir=RULES_DIR)
    summary = adapter.collect()
    assert summary["tool"] == "yara"
    assert "rule_files" in summary
    assert summary["error"] is not None or summary["available"] is True
