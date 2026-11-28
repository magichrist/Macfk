"""Tests for the ClamAV adapter (T-05-04).

ClamAV is optional; these tests mock ``shutil.which`` and the subprocess runner
so no real ClamAV installation is required.
"""

from __future__ import annotations

import integrations.clamav.adapter as adapter_mod
from core.execution.subprocess_runner import SubprocessResult
from integrations.clamav.adapter import ClamavAdapter


def _result(exit_code=0, stdout="", stderr="", error=None):
    return SubprocessResult(
        command=["/usr/bin/clamscan"],
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        timed_out=False,
        output_truncated=False,
        duration_seconds=0.0,
        error=error,
    )


def _patch(monkeypatch, which_path=None, scan_result=None):
    monkeypatch.setattr(adapter_mod.shutil, "which", lambda exe: which_path)
    if scan_result is not None:
        monkeypatch.setattr(adapter_mod, "run_command", lambda *a, **k: scan_result)


def test_not_installed_graceful(monkeypatch, tmp_path) -> None:
    _patch(monkeypatch, which_path=None)
    adapter = ClamavAdapter()
    assert adapter.is_installed() is False
    assert adapter.get_version() is None
    result = adapter.scan_file(tmp_path / "any.bin")
    assert result["scanned"] is False
    assert result["threat"] is None
    assert result["error"] is not None


def test_clean_file(monkeypatch, tmp_path) -> None:
    target = tmp_path / "clean.bin"
    target.write_bytes(b"clean")
    _patch(
        monkeypatch,
        which_path="/usr/bin/clamscan",
        scan_result=_result(exit_code=0, stdout=str(target) + ": OK\n"),
    )
    adapter = ClamavAdapter()
    assert adapter.is_installed() is True
    result = adapter.scan_file(target)
    assert result["scanned"] is True
    assert result["threat"] is None
    assert result["error"] is None


def test_infected_file(monkeypatch, tmp_path) -> None:
    target = tmp_path / "evil.bin"
    target.write_bytes(b"evil")
    _patch(
        monkeypatch,
        which_path="/usr/bin/clamscan",
        scan_result=_result(
            exit_code=1, stdout=str(target) + ": Trojan.Generic FOUND\n"
        ),
    )
    adapter = ClamavAdapter()
    result = adapter.scan_file(target)
    assert result["scanned"] is True
    assert result["threat"] == "Trojan.Generic"
    assert result["error"] is None


def test_clamscan_error_exit_two(monkeypatch, tmp_path) -> None:
    target = tmp_path / "any.bin"
    target.write_bytes(b"x")
    _patch(
        monkeypatch,
        which_path="/usr/bin/clamscan",
        scan_result=_result(exit_code=2, stdout="", stderr="Can't access file\n"),
    )
    adapter = ClamavAdapter()
    result = adapter.scan_file(target)
    assert result["scanned"] is False
    assert result["threat"] is None
    assert "exit 2" in result["error"]


def test_get_version(monkeypatch) -> None:
    _patch(
        monkeypatch,
        which_path="/usr/bin/clamscan",
        scan_result=_result(exit_code=0, stdout="ClamAV 1.3.0/27625/Thu ...\n"),
    )
    adapter = ClamavAdapter()
    assert adapter.get_version() == "ClamAV 1.3.0/27625/Thu ..."


def test_license_and_compatibility() -> None:
    adapter = ClamavAdapter(binary="/usr/bin/clamscan")
    lic = adapter.check_license()
    assert lic["license"] == "GPL-2.0-only"
    comp = adapter.check_output_compatibility()
    assert comp["supported"] is True


def test_collect_summary(monkeypatch) -> None:
    _patch(monkeypatch, which_path=None)
    adapter = ClamavAdapter()
    summary = adapter.collect()
    assert summary["tool"] == "clamscan"
    assert summary["available"] is False
    assert summary["error"] is not None
