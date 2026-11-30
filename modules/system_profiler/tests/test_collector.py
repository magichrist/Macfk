"""Tests for SystemProfiler collectors. Synthetic fixtures only."""

from __future__ import annotations

import asyncio
from pathlib import Path

from system_profiler import collector
from system_profiler.collector import (
    collect_all,
    collect_applications,
    collect_architecture,
    collect_hardware,
    collect_os_info,
    collect_posture_check,
    collect_services,
    collect_storage,
    is_security_software,
    parse_admin_members,
    parse_automatic_updates,
    parse_configuration_profiles,
    parse_df_root,
    parse_displays,
    parse_filevault_status,
    parse_firewall_status,
    parse_gatekeeper_status,
    parse_launchctl_list,
    parse_machine_arch,
    parse_packages,
    parse_profiles_status,
    parse_remote_login,
    parse_secure_boot,
    parse_sip_status,
    parse_sw_vers,
    parse_system_extensions,
    parse_users,
)
from system_profiler.models import ApplicationInfo

from core.execution.subprocess_runner import SubprocessResult

FIXTURES = Path(__file__).parent / "fixtures"


def _run(coro):
    return asyncio.run(coro)


def _text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


# ------------------------------------------------------------------ parsing


def test_collect_services_uses_argument_array() -> None:
    """A bare string command made the runner treat '/' as the executable."""
    calls: list[list[str]] = []

    async def executor(command, **kwargs):
        calls.append(list(command))
        return SubprocessResult(
            command=command,
            exit_code=0,
            stdout="PID\tStatus\tLabel\n-\t0\tcom.apple.example\n",
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
        )

    outcome = _run(collect_services(executor))
    assert calls[0] == ["/bin/launchctl", "list"]
    assert any(s.label == "com.apple.example" for s in outcome["services"])


def test_parse_sw_vers_macos_14():
    data = parse_sw_vers(_text("sw_vers_14.txt"))
    assert data["product_name"] == "macOS"
    assert data["product_version"] == "14.5"
    assert data["build_version"] == "23F79"


def test_parse_sw_vers_macos_15():
    data = parse_sw_vers(_text("sw_vers_15.txt"))
    assert data["product_version"] == "15.8.1"
    assert data["build_version"] == "24H32"


def test_parse_sw_vers_macos_16():
    data = parse_sw_vers(_text("sw_vers_16.txt"))
    assert data["product_version"] == "16.0"
    assert data["build_version"] == "24A5287q"


def test_parse_machine_arch():
    assert parse_machine_arch(_text("uname_arm64.txt")) == "arm64"
    assert parse_machine_arch(_text("uname_x86_64.txt")) == "x86_64"


def test_parse_df_root():
    data = parse_df_root(_text("df_output.txt"))
    assert data["total_bytes"] == 239362496 * 1024
    assert data["available_bytes"] == 23739648 * 1024


def test_parse_df_root_empty():
    assert parse_df_root("") == {"total_bytes": None, "available_bytes": None}


def test_parse_packages():
    assert parse_packages(_text("pkgutil_packages.txt")) == [
        "com.apple.pkg.XProtectPlistConfigData_10_15.16U4379",
        "com.apple.pkg.CLTools_SDK_macOS13",
        "com.example.thirdparty.pkg",
    ]


def test_parse_users():
    assert parse_users(_text("dscl_users.txt")) == [
        "_accessoryupdater",
        "_amavisd",
        "alice",
        "bob",
    ]


def test_parse_admin_members():
    assert parse_admin_members(_text("dscl_admin_members.txt")) == [
        "root",
        "alice",
        "admin-user",
    ]
    assert parse_admin_members("") == []


def test_parse_launchctl_list():
    services = parse_launchctl_list(_text("launchctl_list.txt"))
    labels = [s["label"] for s in services]
    assert labels == [
        "com.apple.SafariHistoryServiceAgent",
        "com.apple.cloudphotod",
        "com.apple.Finder",
        "com.apple.progressd",
    ]
    finder = next(s for s in services if s["label"] == "com.apple.Finder")
    assert finder["pid"] == 592
    assert finder["status"] == "running"
    stopped = next(
        s for s in services if s["label"] == "com.apple.SafariHistoryServiceAgent"
    )
    assert stopped["pid"] is None
    assert stopped["status"] == "stopped"


def test_parse_kextstat_via_collect():
    parsed = collector.parse_kextstat(_text("kextstat.txt"))
    assert len(parsed) == 2
    assert parsed[0]["bundle_id"] == "com.apple.kpi.bsd"
    assert parsed[0]["version"] == "24.6.0"
    assert parsed[1]["bundle_id"] == "com.example.thirdparty.kext"
    assert parsed[1]["version"] == "1.0.0"


def test_parse_system_extensions():
    extensions = parse_system_extensions(_text("systemextensionsctl_list.txt"))
    assert len(extensions) == 2
    assert extensions[0]["team_id"] == "5JZGQTGU4W"
    assert extensions[0]["bundle_id"] == "cn.wch.CH34xVCPDriver"
    assert extensions[0]["version"] == "1.0/1"
    assert extensions[0]["state"] == "activated enabled"
    assert extensions[1]["bundle_id"] == "at.obdev.littlesnitch.networkextension"
    assert extensions[1]["state"] == "activated enabled"


def test_parse_profiles_status():
    assert (
        parse_profiles_status(_text("profiles_status_enrolled.txt"))["enrolled"] is True
    )
    assert (
        parse_profiles_status(_text("profiles_status_not_enrolled.txt"))["enrolled"]
        is False
    )
    assert parse_profiles_status("something else")["enrolled"] is None


def test_parse_configuration_profiles():
    assert parse_configuration_profiles(_text("profiles_P.txt")) == 2
    assert parse_configuration_profiles("HEADER\n") == 0


def test_parse_displays():
    text = (
        "  Color LCD:\n"
        "    Display Type: Retina\n"
        "    Resolution: 3024 x 1964 Retina\n"
        "    Chipset Model: Apple M2 Pro\n"
        "\n"
    )
    displays = parse_displays(text)
    assert len(displays) == 1
    assert displays[0]["name"] == "Color LCD"
    assert displays[0]["chipset_model"] == "Apple M2 Pro"


# ------------------------------------------------------------------ posture parsers


def test_parse_sip_status():
    assert (
        parse_sip_status(_text("csrutil_enabled.txt"), 0, False, None)["enabled"]
        is True
    )
    assert (
        parse_sip_status(_text("csrutil_disabled.txt"), 0, False, None)["enabled"]
        is False
    )
    assert (
        parse_sip_status(_text("csrutil_error.txt"), 1, False, "boom")["enabled"]
        is None
    )


def test_parse_filevault_status():
    assert (
        parse_filevault_status(_text("fdesetup_on.txt"), 0, False, None)["enabled"]
        is True
    )
    assert (
        parse_filevault_status(_text("fdesetup_off.txt"), 0, False, None)["enabled"]
        is False
    )


def test_parse_gatekeeper_status():
    assert (
        parse_gatekeeper_status(_text("spctl_enabled.txt"), 0, False, None)["enabled"]
        is True
    )
    assert (
        parse_gatekeeper_status(_text("spctl_disabled.txt"), 0, False, None)["enabled"]
        is False
    )


def test_parse_firewall_status():
    assert (
        parse_firewall_status(_text("firewall_enabled.txt"), 0, False, None)["enabled"]
        is True
    )
    assert (
        parse_firewall_status(_text("firewall_disabled.txt"), 0, False, None)["enabled"]
        is False
    )


def test_parse_secure_boot():
    assert (
        parse_secure_boot(_text("csrutil_secure_boot_enabled.txt"), 0, False, None)[
            "enabled"
        ]
        is True
    )
    assert (
        parse_secure_boot(_text("csrutil_secure_boot_disabled.txt"), 0, False, None)[
            "enabled"
        ]
        is False
    )


def test_parse_automatic_updates():
    assert (
        parse_automatic_updates(_text("defaults_on.txt"), 0, False, None)["enabled"]
        is True
    )
    assert (
        parse_automatic_updates(_text("defaults_off.txt"), 0, False, None)["enabled"]
        is False
    )


def test_parse_remote_login():
    assert (
        parse_remote_login(_text("launchctl_with_ssh.txt"), 0, False, None)["enabled"]
        is True
    )
    assert (
        parse_remote_login(_text("launchctl_without_ssh.txt"), 0, False, None)[
            "enabled"
        ]
        is False
    )


# ------------------------------------------------------------------ application scanning


def test_collect_applications(tmp_path):
    app_dir = tmp_path / "Applications"
    app_dir.mkdir()
    valid = app_dir / "TestApp.app"
    (valid / "Contents").mkdir(parents=True)
    (valid / "Contents" / "Info.plist").write_bytes(
        (FIXTURES / "Info.plist").read_bytes()
    )

    malformed = app_dir / "BrokenApp.app"
    (malformed / "Contents").mkdir(parents=True)
    (malformed / "Contents" / "Info.plist").write_bytes(
        (FIXTURES / "malformed.plist").read_bytes()
    )

    (app_dir / "NotAnAppFolder").mkdir()
    (app_dir / "NoPlist.app").mkdir()
    (app_dir / "NoPlist.app" / "Contents").mkdir()

    apps = _run(collect_applications(dirs=[app_dir]))["applications"]
    by_path = {a.path: a for a in apps}
    assert valid.as_posix() in by_path
    assert by_path[valid.as_posix()].bundle_id == "com.example.TestApp"
    assert by_path[valid.as_posix()].name == "TestApp"
    assert by_path[valid.as_posix()].version == "1.2.3"
    assert malformed.as_posix() in by_path
    assert by_path[malformed.as_posix()].bundle_id is None


def test_is_security_software():
    assert is_security_software(
        ApplicationInfo(name="Little Snitch", bundle_id="at.obdev.LittleSnitch")
    )
    assert (
        is_security_software(
            ApplicationInfo(name="Calculator", bundle_id="com.apple.Calculator")
        )
        is False
    )


# ------------------------------------------------------------------ section collectors with fake executor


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


def _sysctl_handler(values: dict[str, str]):
    def handler(command):
        if command == ["/usr/bin/sw_vers"]:
            stdout = _text("sw_vers_15.txt")
        elif command == ["/usr/bin/uname", "-r"]:
            stdout = "24.6.0\n"
        elif command == ["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"]:
            stdout = values.get("chip", "Apple M1\n")
        elif command in (
            ["/usr/sbin/sysctl", "-n", "hw.physicalcpu"],
            ["/usr/sbin/sysctl", "-n", "hw.logicalcpu"],
        ):
            stdout = "8\n"
        elif command == ["/usr/sbin/sysctl", "-n", "hw.memsize"]:
            stdout = "8589934592\n"
        else:
            stdout = ""
        return SubprocessResult(
            command=command,
            exit_code=0,
            stdout=stdout,
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
            error=None,
        )

    return handler


def test_collect_os_info_parses_sw_vers():
    executor = FakeExecutor(_sysctl_handler({}))
    section = _run(collect_os_info(executor))
    assert section["os"]["product_name"] == "macOS"
    assert section["os"]["product_version"] == "15.8.1"
    assert section["os"]["build_version"] == "24H32"
    assert section["kernel_release"] == "24.6.0"


def test_collect_architecture_arm64():
    executor = FakeExecutor(_fixture_handler("uname_arm64.txt"))
    section = _run(collect_architecture(executor))
    assert section["architecture"]["machine_arch"] == "arm64"
    # The fake handler returns exit 0 for every command, so proc_translated
    # prints "arm64" (not "1") and Rosetta is reported inactive, not unknown.
    assert section["architecture"]["rosetta_active"] is False


def test_collect_architecture_rosetta_on():
    def handler(command):
        if command == ["/usr/bin/uname", "-m"]:
            stdout = "arm64\n"
        elif command == ["/usr/sbin/sysctl", "-n", "sysctl.proc_translated"]:
            stdout = "1\n"
        else:
            stdout = ""
        return SubprocessResult(
            command=command,
            exit_code=0,
            stdout=stdout,
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
            error=None,
        )

    executor = FakeExecutor(handler)
    section = _run(collect_architecture(executor))
    assert section["architecture"]["machine_arch"] == "arm64"
    assert section["architecture"]["rosetta_active"] is True


def test_collect_hardware():
    executor = FakeExecutor(_sysctl_handler({}))
    section = _run(collect_hardware(executor))
    assert section["hardware"]["chip"] == "Apple M1"
    assert section["hardware"]["physical_cpus"] == 8
    assert section["hardware"]["logical_cpus"] == 8
    assert section["hardware"]["memory_bytes"] == 8589934592


def test_collect_storage():
    executor = FakeExecutor(_fixture_handler("df_output.txt"))
    section = _run(collect_storage(executor))
    assert section["storage"]["total_bytes"] == 239362496 * 1024
    assert section["storage"]["device"] == "/dev/disk3s1s1"


def test_collect_posture_check_sip_enabled():
    executor = FakeExecutor(_fixture_handler("csrutil_enabled.txt"))
    check = _run(collect_posture_check("sip", executor))
    assert check.check == "sip"
    assert check.enabled is True
    assert check.source == "/usr/bin/csrutil"


def test_collect_posture_check_unavailable_records_gap_input():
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
    check = _run(collect_posture_check("sip", executor))
    assert check.enabled is None
    assert check.error == "boom"


def test_collect_all_records_posture_gap():
    def handler(command):
        if command[0] == "/usr/bin/csrutil":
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
        return SubprocessResult(
            command=command,
            exit_code=0,
            stdout="ok",
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
            error=None,
        )

    executor = FakeExecutor(handler)
    outcome = _run(collect_all(executor, sections={"applications": False}))
    assert any(g.resource == "system_profiler:posture:sip" for g in outcome.gaps)
    sip = next(c for c in outcome.posture_checks if c.check == "sip")
    assert sip.enabled is None  # incomplete, never reported as secure
