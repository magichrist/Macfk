"""Read-only collectors for ExtensionHunter.

Reads systemextensionsctl, kextstat and code-signing metadata of extension
bundles. Never installs, unloads, approves, or modifies extensions.
"""

from __future__ import annotations

import plistlib
import re
from pathlib import Path
from typing import Any

from core.contracts import CollectionGap
from core.execution.subprocess_runner import SubprocessResult, run_command

from .models import ExtensionInfo, ExtensionOutcome

_SYSTEM_EXTENSIONS = ["/usr/bin/systemextensionsctl", "list"]
_KEXTSTAT = ["/usr/sbin/kextstat"]
_CODESIGN = "/usr/bin/codesign"

_DEFAULT_EXTENSION_DIRS = [Path("/Library/SystemExtensions")]

_SECTION_TYPE = re.compile(r"---\s+com\.apple\.system_extension\.(\w+)")

_APPLE_SIGNING_AUTHORITIES = {
    "Apple Mac OS Application Signing",
    "Apple iPhone OS Application Signing",
    "Apple Mac OS Kernel Signing",
}


def _split_bundle_version(raw: str) -> tuple[str, str | None]:
    raw = raw.strip()
    match = re.match(r"^(.*?)\s*\(([^)]*)\)\s*$", raw)
    if match:
        return match.group(1).strip(), match.group(2).strip()
    return raw, None


def parse_codesign_output(text: str) -> dict[str, Any]:
    """Parse ``codesign -d -v`` output into identity fields. Pure function."""
    team_id: str | None = None
    match = re.search(r"^TeamIdentifier=(\S+)$", text, re.MULTILINE)
    if match:
        team_id = match.group(1)

    signing_identifier: str | None = None
    match = re.search(r"^Identifier=(\S+)$", text, re.MULTILINE)
    if match:
        signing_identifier = match.group(1)

    authorities = re.findall(r"^Authority=(.+)$", text, re.MULTILINE)
    ad_hoc = bool(re.search(r"adhoc", text, re.IGNORECASE))
    signed = bool(re.search(r"^\s*signed\s*$", text, re.MULTILINE))
    is_apple = bool(
        signing_identifier and signing_identifier.startswith("com.apple.")
    ) or any(authority in _APPLE_SIGNING_AUTHORITIES for authority in authorities)

    return {
        "team_id": team_id,
        "signing_identifier": signing_identifier,
        "authorities": authorities,
        "ad_hoc": ad_hoc,
        "signed": signed,
        "is_apple": is_apple,
    }


def parse_system_extensions(text: str) -> list[dict[str, Any]]:
    """Parse ``systemextensionsctl list`` output (typed sections)."""
    extensions: list[dict[str, Any]] = []
    current_type = "system_extension"
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("---"):
            match = _SECTION_TYPE.match(stripped)
            if match:
                current_type = match.group(1)
            continue
        if stripped[0].isdigit() and "extension(s)" in stripped:
            continue
        if stripped.startswith("enabled\t"):
            continue  # column header
        fields = stripped.split("\t")
        if len(fields) < 4:
            continue
        team_id = fields[2].strip() if fields[2].strip() not in ("", "*") else None
        bundle_id, version = _split_bundle_version(fields[3])
        state_raw = fields[-1].strip().strip("[]")
        state = " ".join(state_raw.split()) if state_raw else "unknown"
        extensions.append(
            {
                "team_id": team_id,
                "bundle_id": bundle_id or None,
                "version": version,
                "state": state,
                "type": current_type,
                "detail": stripped,
            }
        )
    return extensions


_KEXT_LINE = re.compile(
    r"^\s*(\d+)\s+(\d+)\s+\S+\s+\S+\s+\S+\s+(\S+?)\s*\(([^)]*)\)\s+(\S+)(?:\s+(.*))?$"
)


def parse_kextstat(text: str) -> list[dict[str, Any]]:
    extensions: list[dict[str, Any]] = []
    for line in text.splitlines():
        if line.startswith(("Index", "Executing:")):
            continue
        match = _KEXT_LINE.match(line)
        if not match:
            continue
        extensions.append(
            {
                "bundle_id": match.group(3),
                "version": match.group(4),
                "uuid": match.group(5),
                "linked_against": match.group(6) or "",
            }
        )
    return extensions


def find_extension_bundle(bundle_id: str, dirs: list[Path]) -> Path | None:
    """Locate an extension bundle directory by bundle id (read-only)."""
    for directory in dirs:
        if not directory.is_dir():
            continue
        try:
            entries = list(directory.rglob("*"))
        except OSError:
            continue
        for entry in entries:
            if not entry.is_dir():
                continue
            plist = entry / "Contents" / "Info.plist"
            if plist.exists():
                try:
                    data = plistlib.loads(plist.read_bytes())
                except Exception:
                    continue
                if (
                    isinstance(data, dict)
                    and data.get("CFBundleIdentifier") == bundle_id
                ):
                    return entry
    return None


async def collect_extension_identity(
    bundle_path: Path | None, executor=run_command
) -> dict[str, Any]:
    """Inspect one extension bundle's code signature (read-only)."""
    identity: dict[str, Any] = {
        "executable_path": str(bundle_path) if bundle_path else None,
        "signed": None,
        "ad_hoc": False,
        "authorities": [],
        "is_apple": False,
    }
    if not bundle_path:
        return identity
    result: SubprocessResult = await executor(
        [_CODESIGN, "-d", "-v", str(bundle_path)], timeout=30.0
    )
    if result.succeeded:
        parsed = parse_codesign_output(result.stdout + "\n" + result.stderr)
        identity["signed"] = parsed["signed"]
        identity["ad_hoc"] = parsed["ad_hoc"]
        identity["team_id"] = parsed["team_id"]
        identity["authorities"] = parsed["authorities"]
        identity["is_apple"] = parsed["is_apple"]
    else:
        identity["signed"] = False
        identity["error"] = result.error or "codesign failed"
    return identity


async def collect_system_extensions(
    executor=run_command,
    ext_dirs: list[Path] | None = None,
    inspect_signing: bool = True,
) -> tuple[list[ExtensionInfo], list[str], list[CollectionGap]]:
    errors: list[str] = []
    gaps: list[CollectionGap] = []
    directories = ext_dirs or _DEFAULT_EXTENSION_DIRS

    result: SubprocessResult = await executor(_SYSTEM_EXTENSIONS, timeout=30.0)
    if not result.succeeded:
        gaps.append(
            CollectionGap(
                resource="extension_hunter:system_extensions",
                reason=result.error or "systemextensionsctl failed",
                required_permission="root",
            )
        )
        return [], errors, gaps

    parsed = parse_system_extensions(result.stdout)
    extensions: list[ExtensionInfo] = []
    for item in parsed:
        info = ExtensionInfo(
            bundle_id=item.get("bundle_id"),
            version=item.get("version"),
            team_id=item.get("team_id"),
            state=item.get("state"),
            type=item.get("type"),
            detail=item.get("detail", ""),
        )
        if inspect_signing and info.bundle_id:
            bundle_path = find_extension_bundle(info.bundle_id, directories)
            signing = await collect_extension_identity(bundle_path, executor)
            info.executable_path = signing.get("executable_path")
            info.signed = signing.get("signed")
            if signing.get("team_id"):
                info.team_id = signing["team_id"]
            info.ad_hoc = signing.get("ad_hoc", False)
            info.authorities = signing.get("authorities", [])
            info.is_apple = signing.get("is_apple", False)
            if signing.get("error"):
                errors.append(
                    f"signature inspection failed for {info.bundle_id}: {signing['error']}"
                )
        extensions.append(info)
    return extensions, errors, gaps


async def collect_kernel_extensions(
    executor=run_command,
) -> tuple[list[ExtensionInfo], list[str]]:
    errors: list[str] = []
    result: SubprocessResult = await executor(_KEXTSTAT, timeout=30.0)
    if not result.succeeded:
        errors.append(f"kextstat failed: {result.error or 'unknown error'}")
        return [], errors
    parsed = parse_kextstat(result.stdout)
    extensions = [
        ExtensionInfo(
            bundle_id=item["bundle_id"],
            version=item["version"],
            state="loaded",
            type="kernel_extension",
            detail=item.get("linked_against", ""),
        )
        for item in parsed
    ]
    return extensions, errors


async def collect_all(
    executor=run_command,
    sections: dict[str, bool] | None = None,
    trusted_teams: list[str] | None = None,
    ext_dirs: list[Path] | None = None,
    inspect_signing: bool | None = None,
) -> ExtensionOutcome:
    """Collect the extension inventory (read-only)."""
    selected = dict(sections or {"system_extensions": True, "kernel_extensions": True})
    list(trusted_teams or [])
    if inspect_signing is None:
        inspect_signing = True

    outcome = ExtensionOutcome()

    if selected.get("system_extensions", True):
        extensions, section_errors, gaps = await collect_system_extensions(
            executor, ext_dirs=ext_dirs, inspect_signing=inspect_signing
        )
        outcome.system_extensions = extensions
        outcome.errors.extend(section_errors)
        outcome.gaps.extend(gaps)

    if selected.get("kernel_extensions", True):
        extensions, section_errors = await collect_kernel_extensions(executor)
        outcome.kernel_extensions = extensions
        outcome.errors.extend(section_errors)

    return outcome
