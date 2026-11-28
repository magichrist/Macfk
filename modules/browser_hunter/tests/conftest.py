"""Shared synthetic fixtures for BrowserHunter tests.

Nothing depends on the developer's live Mac. ``home_dir`` is overridden so the
collector operates entirely inside ``tmp_path``.
"""

from __future__ import annotations

import asyncio
import json
import plistlib
from pathlib import Path

import pytest

import modules.browser_hunter.collector as collector_mod
from core.execution.subprocess_runner import SubprocessResult
from modules.browser_hunter.collector import BrowserCollector
from modules.browser_hunter.models import ScanOptions


def write_browser_app(
    path: Path,
    identifier: str,
    name: str,
    version: str,
    executable: str | None = None,
) -> Path:
    """Write a minimal .app bundle with an Info.plist."""
    app = path
    exec_name = executable or "Browser"
    (app / "Contents" / "MacOS").mkdir(parents=True, exist_ok=True)
    (app / "Contents" / "MacOS" / exec_name).write_bytes(b"binary")
    plist = {
        "CFBundleIdentifier": identifier,
        "CFBundleName": name,
        "CFBundleShortVersionString": version,
        "CFBundleExecutable": exec_name,
    }
    (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps(plist))
    return app


def write_plain_app(path: Path, name: str = "TextEdit") -> Path:
    """A non-browser .app bundle (must not be enumerated)."""
    return write_browser_app(path, "com.example.textedit", name, "1.0")


def write_extension_manifest(
    support_root: Path,
    browser_id: str,
    extension_id: str,
    name: str,
    version: str,
    permissions: list[str],
) -> Path:
    manifest_dir = support_root / "Default" / "Extensions" / extension_id / version
    manifest_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "name": name,
        "version": version,
        "permissions": permissions,
        "update_url": "https://example.com/update.xml",
    }
    (manifest_dir / "manifest.json").write_text(json.dumps(manifest))
    return manifest_dir / "manifest.json"


def write_native_messaging_host(path: Path, name: str, origins: list[str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"name": name, "allowed_origins": origins}))
    return path


def write_policy_plist(path: Path, policies: dict[str, object]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plistlib.dumps(policies))
    return path


def write_download(path: Path, content: bytes = b"download content") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def _result(exit_code=0, stdout="", stderr="", error=None):
    return SubprocessResult(
        command=["/usr/bin/xattr"],
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        timed_out=False,
        output_truncated=False,
        duration_seconds=0.0,
        error=error,
    )


def patch_run_command(monkeypatch, responses):
    """Replace ``run_command`` with an awaitable dispatch on the command's first
    argument (collectors await the runner)."""

    async def fake(command, **kwargs):
        exe = command[0] if command else ""
        for predicate, result in responses:
            if predicate(exe):
                return result
        return _result(exit_code=1, stderr="no mock for " + str(exe))

    monkeypatch.setattr(collector_mod, "run_command", fake)


@pytest.fixture
def home(tmp_path: Path) -> Path:
    return tmp_path


def collector_for(home: Path, **options) -> BrowserCollector:
    return BrowserCollector(options=ScanOptions(home_dir=str(home), **options))


def collect_downloads(collector: BrowserCollector):
    return asyncio.run(collector.collect_downloads())
