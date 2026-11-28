"""Tests for ExtensionHunter collectors. Synthetic fixtures only."""

from __future__ import annotations

import asyncio
from pathlib import Path

from extension_hunter.collector import (
    _split_bundle_version,
    collect_extension_identity,
    collect_kernel_extensions,
    collect_system_extensions,
    find_extension_bundle,
    parse_codesign_output,
    parse_kextstat,
    parse_system_extensions,
)

from core.execution.subprocess_runner import SubprocessResult

FIXTURES = Path(__file__).parent / "fixtures"


def _run(coro):
    return asyncio.run(coro)


def _text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


# ------------------------------------------------------------------ parsing


def test_parse_system_extensions():
    extensions = parse_system_extensions(_text("systemextensionsctl_list.txt"))
    assert len(extensions) == 2
    driver, network = extensions
    assert driver["type"] == "driver_extension"
    assert driver["team_id"] == "5JZGQTGU4W"
    assert driver["bundle_id"] == "cn.wch.CH34xVCPDriver"
    assert driver["version"] == "1.0/1"
    assert driver["state"] == "activated enabled"
    assert network["type"] == "network_extension"
    assert network["team_id"] == "MLZF7K7B5R"
    assert network["bundle_id"] == "at.obdev.littlesnitch.networkextension"
    assert network["version"] == "6.5/7303"
    assert network["state"] == "activated enabled"


def test_parse_kextstat():
    extensions = parse_kextstat(_text("kextstat.txt"))
    assert len(extensions) == 2
    assert extensions[0]["bundle_id"] == "com.apple.kpi.bsd"
    assert extensions[0]["version"] == "24.6.0"
    assert extensions[1]["bundle_id"] == "com.example.thirdparty.kext"
    assert extensions[1]["version"] == "1.0.0"


def test_split_bundle_version():
    assert _split_bundle_version("cn.wch.CH34xVCPDriver (1.0/1)") == (
        "cn.wch.CH34xVCPDriver",
        "1.0/1",
    )
    assert _split_bundle_version("com.example.ext") == ("com.example.ext", None)


# ------------------------------------------------------------------ codesign


def test_parse_codesign_output_apple_signed():
    parsed = parse_codesign_output(_text("codesign_apple.txt"))
    assert parsed["signed"] is True
    assert parsed["team_id"] == "TEAMAPPLE"
    assert parsed["is_apple"] is True


def test_parse_codesign_output_team_signed():
    parsed = parse_codesign_output(_text("codesign_team.txt"))
    assert parsed["signed"] is True
    assert parsed["team_id"] == "ABCD12345"
    assert parsed["is_apple"] is False


def test_parse_codesign_output_unsigned():
    parsed = parse_codesign_output(_text("codesign_unsigned.txt"))
    assert parsed["signed"] is False
    assert parsed["team_id"] is None
    assert parsed["is_apple"] is False


def test_parse_codesign_output_ad_hoc():
    parsed = parse_codesign_output(_text("codesign_adhoc.txt"))
    assert parsed["ad_hoc"] is True
    assert parsed["signed"] is False


# ------------------------------------------------------------------ bundle discovery


def test_find_extension_bundle(tmp_path):
    root = tmp_path / "Library" / "SystemExtensions"
    team_dir = root / "ABCD1234"
    bundle_dir = team_dir / "com.example.ext"
    (bundle_dir / "Contents").mkdir(parents=True)
    (bundle_dir / "Contents" / "Info.plist").write_bytes(
        (FIXTURES / "Info.plist").read_bytes()
    )

    assert find_extension_bundle("com.example.ext", [root]) == bundle_dir

    assert find_extension_bundle("com.example.missing", [root]) is None
    assert find_extension_bundle("com.example.ext", [tmp_path / "nonexistent"]) is None

    # malformed Info.plist does not crash discovery and does not match
    bad = root / "com.example.bad"
    (bad / "Contents").mkdir(parents=True)
    (bad / "Contents" / "Info.plist").write_bytes(
        (FIXTURES / "malformed.plist").read_bytes()
    )
    assert find_extension_bundle("com.example.bad", [root]) is None


# ------------------------------------------------------------------ section collectors


class FakeExecutor:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    async def __call__(self, command, timeout=30.0, **kwargs):
        self.calls.append(list(command))
        return self.handler(command)


def _fixture_handler(fixture_name: str, exit_code: int = 0):
    def handler(command):
        return SubprocessResult(
            command=command,
            exit_code=exit_code,
            stdout=_text(fixture_name),
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
            error=None,
        )

    return handler


def test_collect_system_extensions_with_signing(tmp_path):
    root = tmp_path / "Library" / "SystemExtensions"
    for bundle_id in (
        "cn.wch.CH34xVCPDriver",
        "at.obdev.littlesnitch.networkextension",
    ):
        bundle_dir = root / "ABCD1234" / bundle_id
        (bundle_dir / "Contents").mkdir(parents=True)
        plist = (
            b'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">\n<dict>\n'
            b"\t<key>CFBundleIdentifier</key>\n\t<string>"
            + bundle_id.encode()
            + b"</string>\n</dict>\n</plist>\n"
        )
        (bundle_dir / "Contents" / "Info.plist").write_bytes(plist)

    def handler(command):
        if command[0] == "/usr/bin/systemextensionsctl":
            return _fixture_handler("systemextensionsctl_list.txt")(command)
        if command[0] == "/usr/bin/codesign":
            return _fixture_handler("codesign_team.txt")(command)
        raise AssertionError(f"unexpected command: {command}")

    executor = FakeExecutor(handler)
    extensions, errors, gaps = _run(
        collect_system_extensions(executor, ext_dirs=[root], inspect_signing=True)
    )
    assert not errors and not gaps
    assert len(extensions) == 2
    for ext in extensions:
        assert ext.signed is True
        assert ext.team_id == "ABCD12345"
        assert ext.is_apple is False
        assert ext.executable_path is not None


def test_collect_system_extensions_bundle_not_found():
    def handler(command):
        if command[0] == "/usr/bin/systemextensionsctl":
            return _fixture_handler("systemextensionsctl_list.txt")(command)
        raise AssertionError("codesign should not run when bundle is not found")

    executor = FakeExecutor(handler)
    extensions, _errors, _gaps = _run(
        collect_system_extensions(
            executor, ext_dirs=[Path("/nonexistent")], inspect_signing=True
        )
    )
    assert len(extensions) == 2
    assert all(ext.signed is None for ext in extensions)


def test_collect_system_extensions_unavailable():
    def failing(command):
        return SubprocessResult(
            command=command,
            exit_code=1,
            stdout="",
            stderr="boom",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
            error="boom",
        )

    executor = FakeExecutor(failing)
    extensions, _errors, gaps = _run(collect_system_extensions(executor))
    assert extensions == []
    assert any(g.resource == "extension_hunter:system_extensions" for g in gaps)


def test_collect_kernel_extensions():
    executor = FakeExecutor(_fixture_handler("kextstat.txt"))
    extensions, errors = _run(collect_kernel_extensions(executor))
    assert not errors
    assert len(extensions) == 2
    assert extensions[0].bundle_id == "com.apple.kpi.bsd"
    assert extensions[0].type == "kernel_extension"
    assert extensions[0].state == "loaded"


def test_collect_extension_identity_codesign_failure():
    def failing(command):
        return SubprocessResult(
            command=command,
            exit_code=1,
            stdout="",
            stderr="no identity",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
            error="no identity",
        )

    executor = FakeExecutor(failing)
    identity = _run(collect_extension_identity(Path("/some/path.app"), executor))
    assert identity["signed"] is False
    assert identity["error"] == "no identity"
