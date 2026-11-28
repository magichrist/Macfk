"""Tests for SystemProfiler normalization."""

from __future__ import annotations

from system_profiler.models import (
    ApplicationInfo,
    ArchitectureInfo,
    ExtensionInfo,
    HardwareInfo,
    OsInfo,
    PostureCheck,
    ServiceInfo,
    StorageInfo,
    SystemProfileOutcome,
    UserGroupInfo,
)
from system_profiler.normalizer import normalize_outcome


def _posture(enabled, error=None):
    return PostureCheck(
        check="sip",
        enabled=enabled,
        status="enabled" if enabled else "disabled",
        source="/usr/bin/csrutil",
        detail="ok",
        error=error,
    )


def test_normalize_os_and_architecture():
    outcome = SystemProfileOutcome(
        os=OsInfo(
            product_name="macOS",
            product_version="15.0",
            build_version="24A",
            kernel_release="24.0.0",
        ),
        architecture=ArchitectureInfo(machine_arch="arm64", rosetta_active=False),
        hardware=HardwareInfo(
            chip="Apple M1", physical_cpus=8, logical_cpus=8, memory_bytes=8589934592
        ),
        storage=StorageInfo(
            device="/dev/disk1",
            total_bytes=500 * 1024**3,
            available_bytes=200 * 1024**3,
        ),
    )
    observations = normalize_outcome(outcome)
    by_type = {o["object_type"]: o for o in observations}
    assert by_type["system_os"]["attributes"]["product_version"] == "15.0"
    assert by_type["system_os"]["attributes"]["kernel_release"] == "24.0.0"
    assert by_type["system_architecture"]["attributes"]["machine_arch"] == "arm64"
    assert by_type["system_architecture"]["attributes"]["rosetta_active"] is False
    assert by_type["system_hardware"]["attributes"]["memory_bytes"] == 8589934592
    assert by_type["system_storage"]["attributes"]["total_bytes"] == 500 * 1024**3


def test_normalize_applications_and_security_software():
    outcome = SystemProfileOutcome(
        applications=[
            ApplicationInfo(
                path="/Applications/Safari.app",
                bundle_id="com.apple.Safari",
                name="Safari",
                version="18.0",
            ),
        ],
        security_software=[
            ApplicationInfo(
                path="/Applications/Little Snitch.app",
                bundle_id="at.obdev.LittleSnitch",
                name="Little Snitch",
            ),
        ],
    )
    observations = normalize_outcome(outcome)
    apps = [o for o in observations if o["object_type"] == "application"]
    assert len(apps) == 1
    assert apps[0]["attributes"]["bundle_id"] == "com.apple.Safari"
    sec = [o for o in observations if o["object_type"] == "security_software"]
    assert len(sec) == 1
    assert sec[0]["attributes"]["apps"][0]["bundle_id"] == "at.obdev.LittleSnitch"


def test_normalize_users_groups_and_services():
    outcome = SystemProfileOutcome(
        users_groups=UserGroupInfo(
            users=["alice"], groups=["staff"], administrators=["root", "alice"]
        ),
        services=[ServiceInfo(label="com.apple.Finder", pid=592, status="running")],
    )
    observations = normalize_outcome(outcome)
    ug = next(o for o in observations if o["object_type"] == "users_groups")
    assert ug["attributes"]["administrators"] == ["root", "alice"]
    svc = next(o for o in observations if o["object_type"] == "launchd_service")
    assert svc["attributes"]["pid"] == 592


def test_normalize_extensions():
    outcome = SystemProfileOutcome(
        system_extensions=[
            ExtensionInfo(
                bundle_id="at.obdev.littlesnitch.networkextension",
                team_id="MLZF7K7B5R",
                state="activated enabled",
                type="system_extension",
            )
        ],
        kernel_extensions=[
            ExtensionInfo(
                bundle_id="com.example.thirdparty.kext",
                version="1.0.0",
                state="loaded",
                type="kernel_extension",
            )
        ],
    )
    observations = normalize_outcome(outcome)
    sysext = next(o for o in observations if o["object_type"] == "system_extension")
    assert sysext["attributes"]["team_id"] == "MLZF7K7B5R"
    kext = next(o for o in observations if o["object_type"] == "kernel_extension")
    assert kext["attributes"]["version"] == "1.0.0"


def test_normalize_mdm_and_profiles():
    outcome = SystemProfileOutcome(
        mdm={
            "enrolled": True,
            "status": "enrolled",
            "detail": "MDM enrollment: Enrolled",
        },
        configuration_profiles=3,
    )
    observations = normalize_outcome(outcome)
    mdm = next(o for o in observations if o["object_type"] == "mdm_enrollment")
    assert mdm["attributes"]["enrolled"] is True
    prof = next(o for o in observations if o["object_type"] == "configuration_profiles")
    assert prof["attributes"]["count"] == 3


def test_normalize_unavailable_posture_keeps_enabled_none():
    outcome = SystemProfileOutcome(
        posture_checks=[_posture(None, error="csrutil missing")]
    )
    observations = normalize_outcome(outcome)
    posture = next(o for o in observations if o["object_type"] == "posture_check")
    assert posture["attributes"]["check"] == "sip"
    assert posture["attributes"]["enabled"] is None
    assert posture["attributes"]["error"] == "csrutil missing"
