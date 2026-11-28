"""Read-only collectors for HardeningAudit.

Runs built-in macOS configuration tools (csrutil, fdesetup, spctl, ...) with
argument arrays and timeouts. Never modifies the system.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from core.execution.subprocess_runner import SubprocessResult, run_command

from .models import CheckResult, CollectionGap, HardeningOutcome

# Executables (argument arrays only; never shell=True).
_CSRSUTIL = "/usr/bin/csrutil"
_FDESETUP = "/usr/bin/fdesetup"
_SPCTL = "/usr/sbin/spctl"
_FIREWALL = "/usr/libexec/ApplicationFirewall/socketfilterfw"
_DEFAULTS = "/usr/bin/defaults"
_LAUNCHCTL = "/bin/launchctl"
_DS_CL = "/usr/bin/dscl"
_PROFILES = "/usr/bin/profiles"

_SOFTWARE_UPDATE_PLIST = "/Library/Preferences/com.apple.SoftwareUpdate.plist"

DEFAULT_CHECKS = [
    "sip",
    "filevault",
    "gatekeeper",
    "firewall",
    "automatic_updates",
    "remote_login",
    "guest_account",
    "secure_boot",
]


def resolve_checks(config_path: str | Path, profile_name: str) -> list[str]:
    """Return the check names for a named profile from config.yaml.

    Pure function: easy to test with synthetic config files. Two different
    profiles must produce different check sets (First.md Module 07: custom
    profiles, not one hardcoded policy).
    """
    import yaml

    data = yaml.safe_load(Path(config_path).read_text(encoding="utf-8")) or {}
    profiles = data.get("profiles") or {}
    profile = profiles.get(profile_name) or {}
    checks = profile.get("checks") or DEFAULT_CHECKS
    return [str(c) for c in checks]


def _unknown(detail: str = "") -> dict[str, Any]:
    return {"enabled": None, "status": "unknown", "detail": detail}


def _fail(result: SubprocessResult, detail: str) -> dict[str, Any]:
    return {
        "enabled": None,
        "status": "unknown",
        "detail": detail or result.error or "command failed",
        "exit_code": result.exit_code,
        "timed_out": result.timed_out,
        "error": result.error,
    }


def parse_sip_status(
    text: str, exit_code: int, timed_out: bool, error: str | None
) -> dict[str, Any]:
    if error or timed_out or exit_code != 0:
        return _unknown(text or error or "csrutil failed")
    match = re.search(r"status:\s*(\w+)", text, re.IGNORECASE)
    status = match.group(1).lower() if match else "unknown"
    return {"enabled": status == "enabled", "status": status, "detail": text.strip()}


def parse_filevault_status(
    text: str, exit_code: int, timed_out: bool, error: str | None
) -> dict[str, Any]:
    if error or timed_out or exit_code != 0:
        return _unknown(text or error or "fdesetup failed")
    lowered = text.lower()
    if "on" in lowered:
        return {"enabled": True, "status": "on", "detail": text.strip()}
    if "off" in lowered:
        return {"enabled": False, "status": "off", "detail": text.strip()}
    return _unknown(text)


def parse_gatekeeper_status(
    text: str, exit_code: int, timed_out: bool, error: str | None
) -> dict[str, Any]:
    if error or timed_out or exit_code != 0:
        return _unknown(text or error or "spctl failed")
    lowered = text.lower()
    if "enabled" in lowered:
        return {"enabled": True, "status": "enabled", "detail": text.strip()}
    if "disabled" in lowered:
        return {"enabled": False, "status": "disabled", "detail": text.strip()}
    return _unknown(text)


def parse_firewall_status(
    text: str, exit_code: int, timed_out: bool, error: str | None
) -> dict[str, Any]:
    if error or timed_out or exit_code != 0:
        return _unknown(text or error or "socketfilterfw failed")
    lowered = text.lower()
    if "enabled" in lowered:
        return {"enabled": True, "status": "enabled", "detail": text.strip()}
    if "disabled" in lowered:
        return {"enabled": False, "status": "disabled", "detail": text.strip()}
    return _unknown(text)


def parse_automatic_updates(
    text: str, exit_code: int, timed_out: bool, error: str | None
) -> dict[str, Any]:
    if error or timed_out or exit_code != 0:
        return _unknown(text or error or "defaults failed")
    stripped = text.strip()
    if stripped in {"1", "true", "yes"}:
        return {"enabled": True, "status": "on", "detail": text.strip()}
    if stripped in {"0", "false", "no"}:
        return {"enabled": False, "status": "off", "detail": text.strip()}
    return _unknown(text)


def parse_remote_login(text: str, exit_code: int, timed_out: bool, error: str | None):
    if error or timed_out or exit_code != 0:
        return _unknown(text or error or "launchctl failed")
    enabled = "ssh" in text.lower() or "sshd" in text.lower()
    return {
        "enabled": enabled,
        "status": "enabled" if enabled else "disabled",
        "detail": text.strip(),
    }


def parse_guest_account(text: str, exit_code: int, timed_out: bool, error: str | None):
    if error or timed_out or exit_code != 0:
        return _unknown(text or error or "dscl failed")
    return {
        "enabled": True,
        "status": "enabled",
        "detail": "Guest account record exists",
    }


def parse_secure_boot(
    text: str, exit_code: int, timed_out: bool, error: str | None
) -> dict[str, Any]:
    if error or timed_out or exit_code != 0:
        return _unknown(text or error or "csrutil secure-boot failed")
    lowered = text.lower()
    if "enabled" in lowered:
        return {"enabled": True, "status": "enabled", "detail": text.strip()}
    if "disabled" in lowered:
        return {"enabled": False, "status": "disabled", "detail": text.strip()}
    return _unknown(text)


_PARSERS = {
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
    "guest_account": ([_DS_CL, ".", "-read", "/Users/Guest"], parse_guest_account),
    "secure_boot": ([_CSRSUTIL, "secure-boot", "status"], parse_secure_boot),
}

_MDM_COMMAND = [_PROFILES, "status", "-type", "enrollment"]
_PROFILES_COMMAND = [_PROFILES, "-P"]


async def collect_check(name: str, executor=run_command) -> CheckResult:
    """Run one hardening check and return :class:`CheckResult`."""
    if name not in _PARSERS:
        return CheckResult(check=name, status="unknown", detail="unknown check")
    command, parser = _PARSERS[name]
    result: SubprocessResult = await executor(command, timeout=30.0)
    parsed = parser(result.stdout, result.exit_code, result.timed_out, result.error)
    return CheckResult(
        check=name,
        enabled=parsed["enabled"],
        status=parsed["status"],
        source=command[0],
        detail=parsed["detail"],
        exit_code=result.exit_code,
        timed_out=result.timed_out,
        error=result.error,
    )


async def collect_mdm(executor=run_command) -> dict[str, Any]:
    result: SubprocessResult = await executor(_MDM_COMMAND, timeout=30.0)
    if result.error or result.timed_out or result.exit_code != 0:
        return {
            "enrolled": None,
            "status": "unknown",
            "detail": result.error or result.stdout or "mdm query failed",
        }
    lowered = result.stdout.lower()
    enrolled = "enrolled" in lowered and "not enrolled" not in lowered
    return {
        "enrolled": enrolled,
        "status": "enrolled" if enrolled else "not_enrolled",
        "detail": result.stdout.strip(),
    }


async def collect_configuration_profiles(executor=run_command) -> int | None:
    result: SubprocessResult = await executor(_PROFILES_COMMAND, timeout=30.0)
    if result.error or result.timed_out or result.exit_code != 0:
        return None
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    return max(0, len(lines) - 1)  # exclude header line


async def collect_all(
    executor=run_command,
    checks: list[str] | None = None,
    include_mdm: bool = False,
    include_profiles: bool = False,
) -> HardeningOutcome:
    """Collect selected hardening checks (read-only)."""
    selected = checks or DEFAULT_CHECKS
    check_results: list[CheckResult] = []
    gaps: list[CollectionGap] = []
    errors: list[str] = []

    for name in selected:
        result = await collect_check(name, executor)
        check_results.append(result)
        if result.enabled is None and (result.error or result.timed_out):
            gaps.append(
                CollectionGap(
                    resource=f"hardening_check:{name}",
                    reason=result.error or "command timed out",
                    required_permission="root",
                )
            )
            errors.append(
                f"hardening check {name} could not complete: {result.error or 'timed out'}"
            )

    outcome = HardeningOutcome(checks=check_results, gaps=gaps, errors=errors)

    if include_mdm:
        outcome.mdm = await collect_mdm(executor)
        if outcome.mdm.get("enrolled") is None:
            outcome.gaps.append(
                CollectionGap(
                    resource="hardening_check:mdm",
                    reason="MDM enrollment status unavailable",
                    required_permission="root",
                )
            )

    if include_profiles:
        outcome.configuration_profiles = await collect_configuration_profiles(executor)
        if outcome.configuration_profiles is None:
            outcome.gaps.append(
                CollectionGap(
                    resource="hardening_check:configuration_profiles",
                    reason="configuration profile inventory unavailable",
                    required_permission="root",
                )
            )

    return outcome
