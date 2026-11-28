"""Read-only collectors for PrivacyHunter.

Only reads: the TCC database, application bundles (Info.plist) and
code-signing metadata via ``codesign``. Never modifies TCC and never
silently changes any system permission.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

from core.execution.subprocess_runner import SubprocessResult, run_command

from .models import AppIdentity, CollectionGap, CollectionOutcome, TCCEntry

_CODESIGN = "/usr/bin/codesign"
_TCC_DB_PATHS = [
    Path.home() / "Library" / "Application Support" / "com.apple.TCC" / "TCC.db",
    Path("/Library/Application Support/com.apple.TCC/TCC.db"),
]
_APPLICATION_DIRS = [Path("/Applications"), Path.home() / "Applications"]

_PURPOSE_DISPLAY = {
    "kTCCServiceFullDiskAccess": "Full Disk Access",
    "kTCCServiceAccessibility": "Accessibility",
    "kTCCServiceInputMonitoring": "Input Monitoring",
    "kTCCServiceScreenCapture": "Screen Recording",
    "kTCCServiceMicrophone": "Microphone",
    "kTCCServiceCamera": "Camera",
    "kTCCServiceLocation": "Location",
    "kTCCServiceContacts": "Contacts",
    "kTCCServiceCalendars": "Calendars",
    "kTCCServiceAppleEvents": "Automation",
}

_AUTH_GRANTED = {2, 3}  # TCC auth values meaning "allowed"


def purpose_display(policy_id: str | None) -> str:
    """Return a human-friendly purpose name for a TCC policy id."""
    if policy_id in _PURPOSE_DISPLAY:
        return _PURPOSE_DISPLAY[policy_id]
    return policy_id or "unknown"


def parse_codesign_output(text: str) -> dict[str, Any]:
    """Parse ``codesign -d -v`` output into identity fields.

    Pure function: easy to test with synthetic ``codesign`` output.
    """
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
    # codesign prints "signed" on a line of its own for valid signatures.
    signed = bool(re.search(r"^\s*signed\s*$", text, re.MULTILINE))
    # "Apple Root CA" appears in many chains, so only treat explicit Apple
    # application-signing authorities or a com.apple.* identifier as Apple.
    _APPLE_SIGNING_AUTHORITIES = {
        "Apple Mac OS Application Signing",
        "Apple iPhone OS Application Signing",
        "Apple Mac OS Kernel Signing",
    }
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


def read_plist_bundle_id(plist_path: Path) -> str | None:
    """Read CFBundleIdentifier from an Info.plist, tolerating malformed files."""
    import plistlib

    try:
        data = plistlib.loads(plist_path.read_bytes())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    bundle_id = data.get("CFBundleIdentifier")
    return bundle_id if isinstance(bundle_id, str) else None


def discover_applications() -> list[Path]:
    """Return application bundle paths in standard user locations."""
    apps: list[Path] = []
    for directory in _APPLICATION_DIRS:
        if not directory.is_dir():
            continue
        try:
            for entry in directory.iterdir():
                if entry.is_dir() and entry.suffix == ".app":
                    apps.append(entry)
        except OSError:
            continue
    return apps


async def collect_tcc_entries(executor=run_command) -> tuple[list[TCCEntry], list[str]]:
    """Read TCC access rows in read-only mode.

    ``executor`` is accepted for signature symmetry but this collector reads
    the SQLite database directly; no subprocess is involved.
    """
    _ = executor  # TCC is read directly, no subprocess needed
    entries: list[TCCEntry] = []
    errors: list[str] = []
    for db_path in _TCC_DB_PATHS:
        if not db_path.exists():
            errors.append(f"tcc database not found: {db_path}")
            continue
        conn = None
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
            cur = conn.execute("SELECT * FROM access")
            names = [description[0] for description in cur.description]

            def column(row: tuple, name: str, _names: list[str] = names):
                try:
                    return row[_names.index(name)]
                except ValueError:
                    return None

            for row in cur.fetchall():
                client = column(row, "client")
                policy_id = column(row, "policy_id")
                auth_value = column(row, "auth_value")
                try:
                    auth_value = int(auth_value) if auth_value is not None else None
                except (TypeError, ValueError):
                    auth_value = None
                last_modified = column(row, "modification_time")
                if last_modified is None:
                    last_modified = column(row, "indate")
                entries.append(
                    TCCEntry(
                        purpose=purpose_display(policy_id),
                        bundle_id=client if isinstance(client, str) else None,
                        client_type=(
                            str(column(row, "client_type"))
                            if column(row, "client_type") is not None
                            else None
                        ),
                        granted=auth_value in _AUTH_GRANTED,
                        auth_value=auth_value,
                        last_modified=str(last_modified)
                        if last_modified is not None
                        else None,
                        policy_id=str(policy_id) if policy_id is not None else None,
                    )
                )
        except sqlite3.Error as exc:
            errors.append(f"cannot read tcc database {db_path}: {exc}")
        finally:
            if conn is not None:
                conn.close()
    return entries, errors


async def collect_app_identity(
    app_path: str | Path, executor=run_command
) -> AppIdentity:
    """Inspect one application bundle's identity (read-only)."""
    path = Path(app_path)
    identity = AppIdentity(path=str(path))

    info_plist = path / "Contents" / "Info.plist"
    if info_plist.exists():
        identity.bundle_id = read_plist_bundle_id(info_plist)

    if path.exists():
        result: SubprocessResult = await executor(
            [_CODESIGN, "-d", "-v", str(path)], timeout=30.0
        )
        combined = result.stdout + "\n" + result.stderr
        if result.succeeded:
            parsed = parse_codesign_output(combined)
            identity.signed = parsed["signed"]
            identity.ad_hoc = parsed["ad_hoc"]
            identity.team_id = parsed["team_id"]
            identity.signing_identifier = parsed["signing_identifier"]
            identity.authorities = parsed["authorities"]
            identity.is_apple = parsed["is_apple"]
        else:
            identity.signed = False
    return identity


async def collect_all(executor=run_command) -> CollectionOutcome:
    """Collect TCC entries and application identities (read-only)."""
    entries, db_errors = await collect_tcc_entries(executor)
    errors: list[str] = list(db_errors)
    gaps: list[CollectionGap] = []

    db_path = None
    for path in _TCC_DB_PATHS:
        if path.exists():
            db_path = path
            break

    if not db_path:
        gaps.append(
            CollectionGap(
                resource="tcc_database",
                reason="no TCC database found on this host",
                required_permission="full_disk_access",
            )
        )
    elif any("cannot read" in error or "cannot open" in error for error in db_errors):
        gaps.append(
            CollectionGap(
                resource="tcc_database",
                reason="TCC database exists but could not be read",
                required_permission="full_disk_access",
            )
        )

    apps: dict[str, AppIdentity] = {}
    try:
        app_paths = discover_applications()
    except OSError as exc:
        app_paths = []
        errors.append(f"application enumeration failed: {exc}")

    for app_path in app_paths:
        try:
            identity = await collect_app_identity(app_path, executor)
        except Exception as exc:  # never crash the module on one bad app
            errors.append(f"identity inspection failed for {app_path}: {exc}")
            continue
        if identity.bundle_id:
            apps[identity.bundle_id] = identity

    return CollectionOutcome(
        entries=entries,
        apps=apps,
        db_path=str(db_path) if db_path else None,
        gaps=gaps,
        errors=errors,
    )
