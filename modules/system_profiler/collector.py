"""Read-only collectors for SystemProfiler.

Inspects hardware, OS, architecture, storage, applications, packages,
users/groups, services, extensions, profiles, MDM and security posture using
read-only macOS tools. Never modifies the system.
"""

from __future__ import annotations

import asyncio
import plistlib
import re
from pathlib import Path
from typing import Any

from core.contracts import CollectionGap
from core.execution.subprocess_runner import SubprocessResult, run_command

from .models import (
    ApplicationInfo,
    ArchitectureInfo,
    DisplayInfo,
    ExtensionInfo,
    HardwareInfo,
    OsInfo,
    PostureCheck,
    ServiceInfo,
    StorageInfo,
    SystemProfileOutcome,
    UserGroupInfo,
)

# --------------------------------------------------------------------------- executables

_SW_VERS = ["/usr/bin/sw_vers"]
_UNAME_ARCH = ["/usr/bin/uname", "-m"]
_UNAME_KERNEL = ["/usr/bin/uname", "-r"]
_SYSCTL = "/usr/sbin/sysctl"
_DF = "/bin/df"
_PKGUTIL = ["/usr/sbin/pkgutil", "--pkgs"]
_DS_CL = "/usr/bin/dscl"
_LAUNCHCTL = "/bin/launchctl"
_KEXTSTAT = ["/usr/sbin/kextstat"]
_SYSTEM_EXTENSIONS = ["/usr/bin/systemextensionsctl", "list"]
_PROFILES = "/usr/bin/profiles"
_SYSTEM_PROFILER = "/usr/sbin/system_profiler"

_APPLICATION_DIRS = [Path("/Applications"), Path.home() / "Applications"]

# Posture checks (read-only mirrors of HardeningAudit's checks).
_CSRSUTIL = "/usr/bin/csrutil"
_FDESETUP = "/usr/bin/fdesetup"
_SPCTL = "/usr/sbin/spctl"
_FIREWALL = "/usr/libexec/ApplicationFirewall/socketfilterfw"
_DEFAULTS = "/usr/bin/defaults"
_SOFTWARE_UPDATE_PLIST = "/Library/Preferences/com.apple.SoftwareUpdate"

DEFAULT_POSTURE_CHECKS = [
    "sip",
    "filevault",
    "gatekeeper",
    "firewall",
    "secure_boot",
    "automatic_updates",
    "remote_login",
]

# Applications whose name/bundle id suggests security software. Observed only
# — presence is reported, never interpreted as proof of protection.
_SECURITY_KEYWORDS = [
    "antivirus",
    "anti-virus",
    "virus",
    "malware",
    "endpoint",
    "crowdstrike",
    "sentinelone",
    "sophos",
    "symantec",
    "mcafee",
    "carbon black",
    "cisco",
    "firewall",
    "vpn",
    "little snitch",
    "netbarrier",
    "intego",
    "malwarebytes",
    "kaspersky",
    "trend micro",
    "bitdefender",
    "eset",
    "jamf",
    "kandji",
    "addigy",
]

# --------------------------------------------------------------------------- parsing helpers


def _lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.strip()]


def parse_sw_vers(text: str) -> dict[str, str | None]:
    """Parse ``sw_vers`` output into product/version/build fields."""
    data: dict[str, str | None] = {
        "product_name": None,
        "product_version": None,
        "build_version": None,
    }
    for line in _lines(text):
        match = re.match(r"^(ProductName|ProductVersion|BuildVersion):\s*(.*)$", line)
        if match:
            key = match.group(1)
            data[
                {
                    "ProductName": "product_name",
                    "ProductVersion": "product_version",
                    "BuildVersion": "build_version",
                }[key]
            ] = match.group(2).strip()
    return data


def parse_machine_arch(text: str) -> str | None:
    """Parse ``uname -m`` output; returns ``arm64``/``x86_64`` or the raw value."""
    stripped = text.strip()
    return stripped or None


def parse_sysctl_value(text: str) -> str:
    return text.strip()


def parse_df_root(text: str) -> dict[str, int | None]:
    """Parse ``df -k /`` output into total/available bytes."""
    for line in _lines(text):
        fields = line.split()
        if len(fields) >= 4 and fields[1].isdigit() and line.endswith("/"):
            total_kb = int(fields[1])
            available_kb = int(fields[3])
            return {
                "total_bytes": total_kb * 1024,
                "available_bytes": available_kb * 1024,
            }
        if len(fields) >= 4 and fields[1].isdigit() and fields[-1] == "/":
            total_kb = int(fields[1])
            available_kb = int(fields[3])
            return {
                "total_bytes": total_kb * 1024,
                "available_bytes": available_kb * 1024,
            }
    return {"total_bytes": None, "available_bytes": None}


def parse_packages(text: str) -> list[str]:
    return [line.strip() for line in _lines(text)]


def parse_users(text: str) -> list[str]:
    return parse_packages(text)


def parse_admin_members(text: str) -> list[str]:
    """Parse ``dscl . -read /Groups/admin GroupMembership`` output."""
    members: list[str] = []
    match = re.search(r"GroupMembership:\s*(.*)", text, re.MULTILINE)
    if match:
        members = [m for m in match.group(1).split() if m]
    return members


def parse_launchctl_list(text: str) -> list[dict[str, Any]]:
    """Parse tab-separated ``launchctl list`` output."""
    services: list[dict[str, Any]] = []
    lines = _lines(text)
    for line in lines[1:]:  # skip header "PID\tStatus\tLabel"
        fields = line.split("\t")
        if len(fields) < 3:
            continue
        pid_raw, status_raw, label = fields[0], fields[1], fields[2]
        pid: int | None = None
        try:
            pid = int(pid_raw)
        except ValueError:
            pid = None
        if pid is not None:
            status = "running"
        elif status_raw in ("-", "0"):
            status = "stopped"
        elif status_raw.lstrip("-").isdigit():
            status = f"stopped(exit {status_raw})"
        else:
            status = f"error({status_raw})"
        services.append({"label": label, "pid": pid, "status": status})
    return services


_KEXT_LINE = re.compile(
    r"^\s*(\d+)\s+(\d+)\s+\S+\s+\S+\s+\S+\s+(\S+?)\s*\(([^)]*)\)\s+(\S+)(?:\s+(.*))?$"
)


def parse_kextstat(text: str) -> list[dict[str, Any]]:
    extensions: list[dict[str, Any]] = []
    for line in _lines(text):
        if line.startswith(("Index", "Executing:")):
            continue
        match = _KEXT_LINE.match(line)
        if not match:
            continue
        extensions.append(
            {
                "index": match.group(1),
                "refs": match.group(2),
                "bundle_id": match.group(3),
                "version": match.group(4),
                "uuid": match.group(5),
                "linked_against": match.group(6) or "",
            }
        )
    return extensions


_SYSEXT_LINE_HEADER = re.compile(r"^\s*enabled\s+")


def parse_system_extensions(text: str) -> list[dict[str, Any]]:
    """Parse ``systemextensionsctl list`` output (tab-separated sections)."""
    extensions: list[dict[str, Any]] = []
    for line in _lines(text):
        if line.startswith("---"):
            continue
        if line[0].isdigit() and "extension(s)" in line:
            continue
        if _SYSEXT_LINE_HEADER.match(line):
            continue
        fields = line.split("\t")
        if len(fields) < 4:
            continue
        raw_bundle = fields[3]
        bundle_id = raw_bundle
        version = None
        match = re.match(r"^(.*?)\s*\(([^)]*)\)\s*$", raw_bundle)
        if match:
            bundle_id = match.group(1).strip()
            version = match.group(2).strip()
        state_raw = fields[-1].strip("[]")
        state = " ".join(state_raw.split()) if state_raw else "unknown"
        extensions.append(
            {
                "team_id": fields[2].strip() if len(fields) > 2 else None,
                "bundle_id": bundle_id or None,
                "version": version,
                "state": state,
                "type": "system_extension",
                "detail": line.strip(),
            }
        )
    return extensions


def parse_profiles_status(text: str) -> dict[str, Any]:
    lowered = text.lower()
    if "not enrolled" in lowered:
        return {"enrolled": False, "status": "not_enrolled", "detail": text.strip()}
    if "enrolled" in lowered:
        return {"enrolled": True, "status": "enrolled", "detail": text.strip()}
    return {"enrolled": None, "status": "unknown", "detail": text.strip()}


def parse_configuration_profiles(text: str) -> int:
    lines = [line for line in text.splitlines() if line.strip()]
    return max(0, len(lines) - 1)  # exclude header line


# Posture-check parsers (read-only, local copies to avoid module coupling).


def _unknown(detail: str = "") -> dict[str, Any]:
    return {"enabled": None, "status": "unknown", "detail": detail}


def parse_sip_status(text, exit_code, timed_out, error):
    if error or timed_out or exit_code != 0:
        return _unknown(text or error or "csrutil failed")
    match = re.search(r"status:\s*(\w+)", text, re.IGNORECASE)
    status = match.group(1).lower() if match else "unknown"
    return {"enabled": status == "enabled", "status": status, "detail": text.strip()}


def parse_filevault_status(text, exit_code, timed_out, error):
    if error or timed_out or exit_code != 0:
        return _unknown(text or error or "fdesetup failed")
    lowered = text.lower()
    if "on" in lowered:
        return {"enabled": True, "status": "on", "detail": text.strip()}
    if "off" in lowered:
        return {"enabled": False, "status": "off", "detail": text.strip()}
    return _unknown(text)


def parse_gatekeeper_status(text, exit_code, timed_out, error):
    if error or timed_out or exit_code != 0:
        return _unknown(text or error or "spctl failed")
    lowered = text.lower()
    if "enabled" in lowered:
        return {"enabled": True, "status": "enabled", "detail": text.strip()}
    if "disabled" in lowered:
        return {"enabled": False, "status": "disabled", "detail": text.strip()}
    return _unknown(text)


def parse_firewall_status(text, exit_code, timed_out, error):
    if error or timed_out or exit_code != 0:
        return _unknown(text or error or "socketfilterfw failed")
    lowered = text.lower()
    if "enabled" in lowered:
        return {"enabled": True, "status": "enabled", "detail": text.strip()}
    if "disabled" in lowered:
        return {"enabled": False, "status": "disabled", "detail": text.strip()}
    return _unknown(text)


def parse_secure_boot(text, exit_code, timed_out, error):
    if error or timed_out or exit_code != 0:
        return _unknown(text or error or "csrutil secure-boot failed")
    lowered = text.lower()
    if "enabled" in lowered:
        return {"enabled": True, "status": "enabled", "detail": text.strip()}
    if "disabled" in lowered:
        return {"enabled": False, "status": "disabled", "detail": text.strip()}
    return _unknown(text)


def parse_automatic_updates(text, exit_code, timed_out, error):
    if error or timed_out or exit_code != 0:
        return _unknown(text or error or "defaults failed")
    stripped = text.strip()
    if stripped in {"1", "true", "yes"}:
        return {"enabled": True, "status": "on", "detail": text.strip()}
    if stripped in {"0", "false", "no"}:
        return {"enabled": False, "status": "off", "detail": text.strip()}
    return _unknown(text)


def parse_remote_login(text, exit_code, timed_out, error):
    if error or timed_out or exit_code != 0:
        return _unknown(text or error or "launchctl failed")
    enabled = "ssh" in text.lower() or "sshd" in text.lower()
    return {
        "enabled": enabled,
        "status": "enabled" if enabled else "disabled",
        "detail": text.strip(),
    }


_POSTURE_PARSERS = {
    "sip": ([_CSRSUTIL, "status"], parse_sip_status),
    "filevault": ([_FDESETUP, "status"], parse_filevault_status),
    "gatekeeper": ([_SPCTL, "--status"], parse_gatekeeper_status),
    "firewall": ([_FIREWALL, "--getglobalstate"], parse_firewall_status),
    "automatic_updates": (
        [
            _DEFAULTS,
            "read",
            "/Library/Preferences/com.apple.SoftwareUpdate",
            "AutomaticCheckEnabled",
        ],
        parse_automatic_updates,
    ),
    "remote_login": ([_LAUNCHCTL, "list"], parse_remote_login),
    "secure_boot": ([_CSRSUTIL, "secure-boot", "status"], parse_secure_boot),
}


def parse_displays(text: str) -> list[dict[str, str | None]]:
    displays: list[dict[str, str | None]] = []
    current: dict[str, str | None] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            if current:
                displays.append(current)
                current = {}
            continue
        if stripped.endswith(":"):
            current["name"] = stripped[:-1].strip()
            continue
        if ":" in stripped:
            key, _, value = stripped.partition(":")
            key = key.strip().lower()
            value = value.strip()
            if key == "display type":
                current["display_type"] = value
            elif key == "resolution":
                current["resolution"] = value
            elif key == "chipset model":
                current["chipset_model"] = value
    if current:
        displays.append(current)
    return displays


# --------------------------------------------------------------------------- section collectors


def _gap(
    resource: str, reason: str, result: SubprocessResult | None = None
) -> CollectionGap:
    return CollectionGap(
        resource=resource,
        reason=reason,
        required_permission=(result.error and "root") or None,
    )


async def _run(executor, command, timeout: float = 30.0) -> SubprocessResult:
    return await executor(command, timeout=timeout)


async def collect_os_info(executor=run_command) -> dict[str, Any]:
    result = await _run(executor, _SW_VERS)
    info: dict[str, str | None] = {
        "product_name": None,
        "product_version": None,
        "build_version": None,
    }
    kernel_release = None
    if result.succeeded:
        info = parse_sw_vers(result.stdout)
    kernel_result = await _run(executor, _UNAME_KERNEL)
    if kernel_result.succeeded:
        kernel_release = kernel_result.stdout.strip() or None
    return {
        "os": info,
        "kernel_release": kernel_release,
        "result": result,
        "kernel_result": kernel_result,
    }


async def collect_architecture(executor=run_command) -> dict[str, Any]:
    result = await _run(executor, _UNAME_ARCH)
    arch = parse_machine_arch(result.stdout) if result.succeeded else None
    rosetta = None
    if result.succeeded:
        trans = await _run(
            executor, ["/usr/sbin/sysctl", "-n", "sysctl.proc_translated"]
        )
        if trans.succeeded:
            rosetta = trans.stdout.strip() == "1"
    return {
        "architecture": {"machine_arch": arch, "rosetta_active": rosetta},
        "result": result,
    }


async def collect_hardware(executor=run_command) -> dict[str, Any]:
    info: dict[str, Any] = {
        "chip": None,
        "physical_cpus": None,
        "logical_cpus": None,
        "memory_bytes": None,
    }
    results = await asyncio.gather(
        _run(executor, [_SYSCTL, "-n", "machdep.cpu.brand_string"]),
        _run(executor, [_SYSCTL, "-n", "hw.physicalcpu"]),
        _run(executor, [_SYSCTL, "-n", "hw.logicalcpu"]),
        _run(executor, [_SYSCTL, "-n", "hw.memsize"]),
    )
    if results[0].succeeded:
        info["chip"] = results[0].stdout.strip() or None
    for key, result in (
        ("physical_cpus", results[1]),
        ("logical_cpus", results[2]),
        ("memory_bytes", results[3]),
    ):
        if result.succeeded:
            try:
                info[key] = int(result.stdout.strip())
            except ValueError:
                pass
    return {"hardware": info, "results": results}


async def collect_storage(executor=run_command) -> dict[str, Any]:
    result = await _run(executor, [_DF, "-k", "/"])
    info: dict[str, int | None] = {"total_bytes": None, "available_bytes": None}
    device = None
    if result.succeeded:
        parsed = parse_df_root(result.stdout)
        info = parsed
        fields = result.stdout.splitlines()[-1].split() if result.stdout.strip() else []
        device = fields[0] if fields else None
    return {"storage": {"device": device, **info}, "result": result}


async def collect_displays(executor=run_command) -> dict[str, Any]:
    result = await _run(
        executor, [_SYSTEM_PROFILER, "SPDisplaysDataType"], timeout=60.0
    )
    displays = parse_displays(result.stdout) if result.succeeded else []
    return {"displays": [DisplayInfo(**d) for d in displays], "result": result}


async def collect_applications(dirs: list[Path] | None = None) -> dict[str, Any]:
    apps: list[ApplicationInfo] = []
    for directory in dirs or _APPLICATION_DIRS:
        if not directory.is_dir():
            continue
        try:
            entries = list(directory.iterdir())
        except OSError:
            continue
        for entry in entries:
            if not (entry.is_dir() and entry.suffix == ".app"):
                continue
            app = ApplicationInfo(path=str(entry), name=entry.stem)
            plist = entry / "Contents" / "Info.plist"
            if plist.exists():
                try:
                    data = plistlib.loads(plist.read_bytes())
                    if isinstance(data, dict):
                        bundle_id = data.get("CFBundleIdentifier")
                        if isinstance(bundle_id, str):
                            app.bundle_id = bundle_id
                        name = data.get("CFBundleName") or data.get(
                            "CFBundleDisplayName"
                        )
                        if isinstance(name, str):
                            app.name = name
                        version = data.get("CFBundleShortVersionString")
                        if isinstance(version, str):
                            app.version = version
                except (
                    Exception
                ):  # malformed or unreadable plist: inventory without identity
                    pass
            apps.append(app)
    return {"applications": apps}


def is_security_software(app: ApplicationInfo) -> bool:
    text = f"{app.name or ''} {app.bundle_id or ''}".lower()
    return any(keyword in text for keyword in _SECURITY_KEYWORDS)


async def collect_packages(executor=run_command) -> dict[str, Any]:
    result = await _run(executor, _PKGUTIL)
    packages = parse_packages(result.stdout) if result.succeeded else []
    return {"packages": packages, "result": result}


async def collect_users_groups(executor=run_command) -> dict[str, Any]:
    user_result = await _run(executor, [_DS_CL, ".", "-list", "/Users"])
    group_result = await _run(executor, [_DS_CL, ".", "-list", "/Groups"])
    users = parse_users(user_result.stdout) if user_result.succeeded else []
    groups = parse_users(group_result.stdout) if group_result.succeeded else []
    admins: list[str] = []
    admin_result = await _run(
        executor, [_DS_CL, ".", "-read", "/Groups/admin", "GroupMembership"]
    )
    if admin_result.succeeded:
        admins = parse_admin_members(admin_result.stdout)
    return {
        "users_groups": {"users": users, "groups": groups, "administrators": admins},
        "results": [user_result, group_result, admin_result],
    }


async def collect_services(executor=run_command) -> dict[str, Any]:
    # Must be an argument array; a bare string made the runner treat "/" as
    # the executable and report a spurious permission error.
    result = await _run(executor, [_LAUNCHCTL, "list"])
    services = (
        [ServiceInfo(**s) for s in parse_launchctl_list(result.stdout)]
        if result.succeeded
        else []
    )
    return {"services": services, "result": result}


async def collect_kernel_extensions(executor=run_command) -> dict[str, Any]:
    result = await _run(executor, _KEXTSTAT)
    parsed = parse_kextstat(result.stdout) if result.succeeded else []
    extensions = [
        ExtensionInfo(
            bundle_id=item["bundle_id"],
            version=item["version"],
            state="loaded",
            type="kernel_extension",
        )
        for item in parsed
    ]
    return {"kernel_extensions": extensions, "result": result, "parsed": parsed}


async def collect_system_extensions(executor=run_command) -> dict[str, Any]:
    result = await _run(executor, _SYSTEM_EXTENSIONS)
    parsed = parse_system_extensions(result.stdout) if result.succeeded else []
    extensions = [
        ExtensionInfo(
            bundle_id=item.get("bundle_id"),
            version=item.get("version"),
            team_id=item.get("team_id"),
            state=item.get("state"),
            type=item.get("type") or "system_extension",
        )
        for item in parsed
    ]
    return {"system_extensions": extensions, "result": result}


async def collect_mdm(executor=run_command) -> dict[str, Any]:
    result = await _run(executor, [_PROFILES, "status", "-type", "enrollment"])
    if result.succeeded:
        return {"mdm": parse_profiles_status(result.stdout)}
    return {
        "mdm": {
            "enrolled": None,
            "status": "unknown",
            "detail": result.error or "mdm query failed",
        },
        "result": result,
    }


async def collect_configuration_profiles(executor=run_command) -> dict[str, Any]:
    result = await _run(executor, [_PROFILES, "-P"])
    if result.succeeded:
        return {"configuration_profiles": parse_configuration_profiles(result.stdout)}
    return {"configuration_profiles": None, "result": result}


async def collect_posture_check(name: str, executor=run_command) -> PostureCheck:
    if name not in _POSTURE_PARSERS:
        return PostureCheck(check=name, status="unknown", detail="unknown check")
    command, parser = _POSTURE_PARSERS[name]
    result: SubprocessResult = await executor(command, timeout=30.0)
    parsed = parser(result.stdout, result.exit_code, result.timed_out, result.error)
    return PostureCheck(
        check=name,
        enabled=parsed["enabled"],
        status=parsed["status"],
        source=command[0],
        detail=parsed["detail"],
        exit_code=result.exit_code,
        timed_out=result.timed_out,
        error=result.error,
    )


async def collect_all(
    executor=run_command,
    sections: dict[str, bool] | None = None,
    posture_checks: list[str] | None = None,
) -> SystemProfileOutcome:
    """Collect the system profile (read-only)."""
    selected_sections = dict(sections or {})
    selected_checks = list(posture_checks or DEFAULT_POSTURE_CHECKS)

    outcome = SystemProfileOutcome()
    section_errors: list[str] = []
    gaps: list[CollectionGap] = []

    def record(
        section_name: str,
        result: SubprocessResult | None = None,
        error: str | None = None,
    ) -> None:
        if error:
            section_errors.append(error)
            gaps.append(
                _gap(f"system_profiler:{section_name}", error, result=result)
            )

    # ------------------------------------------------------------------ independent sections
    os_section = await collect_os_info(executor)
    arch_section = await collect_architecture(executor)
    hardware_section = await collect_hardware(executor)
    storage_section = await collect_storage(executor)
    apps_section = await collect_applications()
    packages_section = await collect_packages(executor)
    users_section = await collect_users_groups(executor)
    services_section = await collect_services(executor)
    extensions_section = await collect_system_extensions(executor)
    kext_section = await collect_kernel_extensions(executor)
    displays_section = await collect_displays(executor)
    mdm_section = await collect_mdm(executor)
    profiles_section = await collect_configuration_profiles(executor)

    outcome.os = OsInfo(**os_section["os"], kernel_release=os_section["kernel_release"])
    if not os_section["result"].succeeded:
        record("os", os_section["result"], os_section["result"].error)

    arch_info = arch_section["architecture"]
    outcome.architecture = ArchitectureInfo(**arch_info)
    if not arch_section["result"].succeeded:
        record("architecture", arch_section["result"], arch_section["result"].error)

    hw_info = hardware_section["hardware"]
    outcome.hardware = HardwareInfo(**hw_info)
    for result in hardware_section["results"]:
        if not result.succeeded:
            record("hardware", result, result.error)

    storage_info = storage_section["storage"]
    outcome.storage = StorageInfo(**storage_info)
    if not storage_section["result"].succeeded:
        record("storage", storage_section["result"], storage_section["result"].error)

    if selected_sections.get("displays", True):
        outcome.displays = displays_section["displays"]
        if not displays_section["result"].succeeded:
            record(
                "displays", displays_section["result"], displays_section["result"].error
            )

    outcome.applications = apps_section["applications"]
    outcome.security_software = [
        a for a in apps_section["applications"] if is_security_software(a)
    ]

    if not packages_section["result"].succeeded:
        record("packages", packages_section["result"], packages_section["result"].error)
    else:
        outcome.packages = packages_section["packages"]

    ug = users_section["users_groups"]
    outcome.users_groups = UserGroupInfo(**ug)
    for result in users_section["results"]:
        if not result.succeeded:
            record("users_groups", result, result.error)

    outcome.services = services_section["services"]
    if not services_section["result"].succeeded:
        record("services", services_section["result"], services_section["result"].error)

    outcome.system_extensions = extensions_section["system_extensions"]
    if not extensions_section["result"].succeeded:
        record(
            "system_extensions",
            extensions_section["result"],
            extensions_section["result"].error,
        )

    outcome.kernel_extensions = kext_section["kernel_extensions"]
    if not kext_section["result"].succeeded:
        record(
            "kernel_extensions", kext_section["result"], kext_section["result"].error
        )

    outcome.mdm = mdm_section["mdm"]
    if "result" in mdm_section and not mdm_section["result"].succeeded:
        record("mdm", mdm_section["result"], mdm_section["result"].error)

    outcome.configuration_profiles = profiles_section["configuration_profiles"]
    if "result" in profiles_section and not profiles_section["result"].succeeded:
        record(
            "configuration_profiles",
            profiles_section["result"],
            profiles_section["result"].error,
        )

    # ------------------------------------------------------------------ posture checks
    posture_results = await asyncio.gather(
        *(collect_posture_check(name, executor) for name in selected_checks)
    )
    outcome.posture_checks = list(posture_results)
    for check in posture_results:
        if check.enabled is None and (check.error or check.timed_out):
            gaps.append(
                CollectionGap(
                    resource=f"system_profiler:posture:{check.check}",
                    reason=check.error or "command timed out",
                    required_permission="root",
                )
            )
            section_errors.append(
                f"posture check {check.check} could not complete: {check.error or 'timed out'}"
            )

    outcome.gaps = gaps
    outcome.errors = section_errors
    return outcome
