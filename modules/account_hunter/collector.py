"""AccountHunter collection layer (First.md Module 10).

Read-only local identity and authentication investigation:

* Local accounts from OpenDirectory directories (``/var/db/dslocal/...``)
* Admin group membership
* SSH authorized keys and Remote Login state
* Login history (``last``), active sessions (``who``), sudo log
* Failed-login counts from the system auth log

Nothing is modified. Collection supports live execution through the shared
subprocess runner (:mod:`core.execution.subprocess_runner`) with timeouts and
bounded output, plus fixture-based execution for tests.

All subprocess execution uses argument arrays only (never ``shell=True``).
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import os
import plistlib
import re
from pathlib import Path
from typing import Any

from core.execution.subprocess_runner import run_command

from .models import (
    AccountMeta,
    AccountOutcome,
    LoginEntry,
    RemoteLoginMeta,
    SessionEntry,
    SshKeyMeta,
    SudoEntry,
)

USERS_DIR = Path("/var/db/dslocal/nodes/Default/users")
ADMIN_GROUP_PLIST = Path("/var/db/dslocal/nodes/Default/groups/admin.plist")
SSH_CONFIG = Path("/etc/ssh/sshd_config")
AUTH_LOG = Path("/var/log/auth.log")
SUDO_LOG = Path("/var/log/sudo.log")
LAST_COMMAND = ["/usr/bin/last"]
WHO_COMMAND = ["/usr/bin/who"]
SYSTEMSETUP_COMMAND = ["/usr/sbin/systemsetup", "-getremotelogin"]

_SERVICE_UID_LIMIT = 500

_LAST_LINE_RE = re.compile(r"^(?P<user>\S+)\s+(?P<tty>\S+)\s+(?P<rest>.+)$")
_SUDO_LINE_RE = re.compile(
    r"^(?P<user>\S+)\s*:\s*TTY=(?P<tty>\S+)\s*;\s*.*?COMMAND=(?P<command>.+)$"
)
_FAILED_RE = re.compile(r"(?i)failed|authentication failure")
_KEY_LINE_RE = re.compile(r"^(?P<ktype>\S+)\s+(?P<key>\S+)(?:\s+(?P<comment>.*))?$")


def _utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat()


def _recently_created(created: str | None, days: int) -> bool:
    if not created:
        return False
    try:
        value = float(created)
    except (TypeError, ValueError):
        return False
    try:
        moment = datetime.datetime.fromtimestamp(value, tz=datetime.UTC)
    except (OverflowError, OSError, ValueError):
        return False
    cutoff = datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=days)
    return moment >= cutoff


def _plist_field(plist: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in plist:
            return plist[key]
    return None


def _parse_account_plist(path: Path) -> dict[str, Any] | None:
    try:
        with path.open("rb") as handle:
            plist = plistlib.load(handle)
    except Exception:
        return None
    if not isinstance(plist, dict):
        return None
    username = str(
        _plist_field(plist, "dsAttrTypeStandard:RecordName", "name") or path.stem
    )
    try:
        uid = int(_plist_field(plist, "dsAttrTypeStandard:UniqueID", "uid") or -1)
    except (TypeError, ValueError):
        uid = -1
    try:
        gid = int(_plist_field(plist, "dsAttrTypeStandard:PrimaryGroupID", "gid") or -1)
    except (TypeError, ValueError):
        gid = -1
    return {
        "username": username,
        "uid": uid if uid >= 0 else None,
        "gid": gid if gid >= 0 else None,
        "shell": str(
            _plist_field(plist, "dsAttrTypeStandard:UserShell", "shell") or ""
        ),
        "home": str(
            _plist_field(plist, "dsAttrTypeStandard:NFSHomeDirectory", "home") or ""
        ),
        "realname": str(
            _plist_field(plist, "dsAttrTypeStandard:RealName", "realname") or ""
        ),
        "created": str(_plist_field(plist, "created") or ""),
        "source_path": str(path),
    }


def _account_type(username: str, uid: int | None) -> str:
    if uid is not None and uid < _SERVICE_UID_LIMIT and username.startswith("_"):
        return "service"
    return "local"


async def _collect_users_dscl(
    *, timeout: float
) -> tuple[list[dict[str, Any]], list[str]]:
    """Enumerate local accounts via OpenDirectory ``dscl``.

    Modern macOS no longer ships /var/db/dslocal plists, so this is the live
    source for local accounts. A handful of bulk queries avoids one subprocess
    per account.
    """
    result = await run_command(
        ["/usr/bin/dscl", ".", "-list", "/Users"],
        timeout=timeout,
        max_output=1_048_576,
    )
    if result.error:
        return [], [f"user directory unavailable: {result.error}"]
    if result.exit_code != 0:
        detail = result.stderr.strip() or f"exit {result.exit_code}"
        return [], [f"user enumeration failed: {detail}"]

    names = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    if not names:
        return [], []

    fields: dict[str, dict[str, str]] = {}
    for key, field in (
        ("UniqueID", "uid"),
        ("PrimaryGroupID", "gid"),
        ("UserShell", "shell"),
        ("NFSHomeDirectory", "home"),
        ("RealName", "realname"),
    ):
        values = await run_command(
            ["/usr/bin/dscl", ".", "-list", "/Users", key],
            timeout=timeout,
            max_output=1_048_576,
        )
        if not values.succeeded:
            continue
        for line in values.stdout.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                fields.setdefault(parts[0], {})[field] = parts[1].strip()

    accounts: list[dict[str, Any]] = []
    for username in names:
        info = fields.get(username, {})
        try:
            uid = int(info.get("uid", -1))
        except ValueError:
            uid = -1
        try:
            gid = int(info.get("gid", -1))
        except ValueError:
            gid = -1
        accounts.append(
            {
                "username": username,
                "uid": uid if uid >= 0 else None,
                "gid": gid if gid >= 0 else None,
                "shell": info.get("shell", ""),
                "home": info.get("home", ""),
                "realname": info.get("realname", ""),
                "created": "",
                "source_path": "dscl:.",
            }
        )
    return accounts, []


async def _collect_users(
    *, fixture_dir: str | Path | None, timeout: float
) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    accounts: list[dict[str, Any]] = []
    if fixture_dir:
        users_dir = Path(fixture_dir) / "users"
        if users_dir.is_dir():
            for path in sorted(users_dir.glob("*.plist")):
                parsed = _parse_account_plist(path)
                if parsed:
                    accounts.append(parsed)
        return accounts, errors
    if not USERS_DIR.is_dir():
        # Legacy dslocal plists were removed in modern macOS. Fall back to
        # OpenDirectory instead of reporting a fatal collection error.
        return await _collect_users_dscl(timeout=timeout)
    for path in sorted(USERS_DIR.glob("*.plist")):
        try:
            parsed = _parse_account_plist(path)
        except Exception as exc:
            errors.append(f"account {path.name}: {type(exc).__name__}: {exc}")
            continue
        if parsed:
            accounts.append(parsed)
    return accounts, errors


async def _collect_admin_members(
    *, fixture_dir: str | Path | None, timeout: float
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    if fixture_dir:
        path = Path(fixture_dir) / "groups" / "admin.plist"
        if not path.is_file():
            return [], errors
        try:
            raw = await asyncio.to_thread(path.read_bytes)
            plist = plistlib.loads(raw)
        except Exception:
            return [], errors
        members = (
            _plist_field(plist, "dsAttrTypeStandard:GroupMembership", "members") or []
        )
        return [str(m) for m in members], errors
    if not ADMIN_GROUP_PLIST.is_file():
        result = await run_command(
            ["/usr/bin/dscl", ".", "-read", "/Groups/admin", "GroupMembership"],
            timeout=timeout,
            max_output=65536,
        )
        if result.error:
            return [], [f"admin group unavailable: {result.error}"]
        if result.exit_code != 0:
            detail = result.stderr.strip() or f"exit {result.exit_code}"
            return [], [f"admin group unavailable: {detail}"]
        for line in result.stdout.splitlines():
            if line.strip().startswith("GroupMembership:"):
                members = line.split(":", 1)[1].split()
                return [str(m) for m in members], errors
        return [], errors
    try:
        raw = await asyncio.to_thread(ADMIN_GROUP_PLIST.read_bytes)
        plist = plistlib.loads(raw)
    except Exception as exc:
        errors.append(f"admin group plist: {type(exc).__name__}: {exc}")
        return [], errors
    members = _plist_field(plist, "dsAttrTypeStandard:GroupMembership", "members") or []
    return [str(m) for m in members], errors


def _parse_authorized_keys(text: str, username: str) -> list[dict[str, Any]]:
    keys: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = _KEY_LINE_RE.match(line)
        if not match:
            continue
        body = match.group("key") or ""
        fingerprint = (
            hashlib.sha256(body.encode("utf-8")).hexdigest()[:16] if body else None
        )
        keys.append(
            {
                "username": username,
                "fingerprint": fingerprint,
                "key_type": match.group("ktype"),
                "comment": match.group("comment") or "",
            }
        )
    return keys


async def _collect_ssh_keys(
    *, fixture_dir: str | Path | None, timeout: float, accounts: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    keys: list[dict[str, Any]] = []
    if fixture_dir:
        keys_dir = Path(fixture_dir) / "ssh" / "authorized_keys"
        if keys_dir.is_dir():
            for account in accounts:
                path = keys_dir / f"{account['username']}"
                if path.is_file():
                    try:
                        keys.extend(
                            _parse_authorized_keys(
                                path.read_text(encoding="utf-8", errors="replace"),
                                account["username"],
                            )
                        )
                    except OSError as exc:
                        errors.append(f"authorized keys {path}: {exc}")
        return keys, errors
    # Real mode: current user plus any account with a known home directory.
    candidates: list[tuple[str, Path]] = []
    home = Path.home()
    if home and home.is_dir():
        try:
            current = os.getlogin()
        except OSError:
            current = home.name
        candidates.append((current, home / ".ssh" / "authorized_keys"))
    for account in accounts:
        home_str = account.get("home") or ""
        if home_str:
            candidates.append(
                (account["username"], Path(home_str) / ".ssh" / "authorized_keys")
            )
    seen = set()
    for username, path in candidates:
        if username in seen or not path.is_file():
            continue
        seen.add(username)
        try:
            keys.extend(
                _parse_authorized_keys(
                    path.read_text(encoding="utf-8", errors="replace"), username
                )
            )
        except OSError as exc:
            errors.append(f"authorized keys {path}: {exc}")
    return keys, errors


async def _collect_remote_login(
    *, fixture_dir: str | Path | None, timeout: float
) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if fixture_dir:
        path = Path(fixture_dir) / "ssh" / "remotelogin.txt"
        if not path.is_file():
            return False, errors
        return path.read_text(encoding="utf-8", errors="replace").strip().lower() in (
            "on",
            "true",
            "1",
            "yes",
        ), errors
    result = await run_command(SYSTEMSETUP_COMMAND, timeout=timeout, max_output=4096)
    if result.error:
        errors.append(f"systemsetup unavailable: {result.error}")
        return False, errors
    if result.exit_code != 0:
        errors.append(f"systemsetup exited {result.exit_code}: {result.stderr.strip()}")
        return False, errors
    return "on" in result.stdout.lower(), errors


def _parse_last(text: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.rstrip("\n")
        if not line.strip():
            continue
        match = _LAST_LINE_RE.match(line)
        if not match:
            continue
        user = match.group("user")
        if user in ("reboot", "shutdown", "wtmp"):
            continue
        rest = match.group("rest").strip()
        parts = rest.split(None, 4)
        time = " ".join(parts[:4]) if len(parts) >= 4 else rest
        entries.append(
            {"username": user, "tty": match.group("tty"), "time": time, "host": rest}
        )
    return entries


async def _collect_logins(
    *, fixture_dir: str | Path | None, timeout: float
) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    if fixture_dir:
        path = Path(fixture_dir) / "last.txt"
        if not path.is_file():
            return [], errors
        return _parse_last(path.read_text(encoding="utf-8", errors="replace")), errors
    result = await run_command(LAST_COMMAND, timeout=timeout, max_output=1_048_576)
    if result.error:
        errors.append(f"last unavailable: {result.error}")
        return [], errors
    if result.exit_code != 0:
        errors.append(f"last exited {result.exit_code}: {result.stderr.strip()}")
        return [], errors
    return _parse_last(result.stdout), errors


async def _collect_sessions(
    *, fixture_dir: str | Path | None, timeout: float
) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    if fixture_dir:
        path = Path(fixture_dir) / "who.txt"
        if not path.is_file():
            return [], errors
        entries = []
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 2)
            if len(parts) >= 2:
                entries.append(
                    {
                        "username": parts[0],
                        "tty": parts[1],
                        "time": parts[2] if len(parts) > 2 else "",
                    }
                )
        return entries, errors
    result = await run_command(WHO_COMMAND, timeout=timeout, max_output=1_048_576)
    if result.error:
        errors.append(f"who unavailable: {result.error}")
        return [], errors
    if result.exit_code != 0:
        errors.append(f"who exited {result.exit_code}: {result.stderr.strip()}")
        return [], errors
    entries = []
    for line in result.stdout.splitlines():
        parts = line.split(None, 2)
        if len(parts) >= 2:
            entries.append(
                {
                    "username": parts[0],
                    "tty": parts[1],
                    "time": parts[2] if len(parts) > 2 else "",
                }
            )
    return entries, errors


def _parse_sudo_log(text: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for line in text.splitlines():
        match = _SUDO_LINE_RE.match(line.strip())
        if match:
            entries.append(
                {
                    "user": match.group("user"),
                    "tty": match.group("tty"),
                    "command": match.group("command"),
                }
            )
    return entries


async def _collect_sudo(
    *, fixture_dir: str | Path | None, timeout: float
) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    if fixture_dir:
        path = Path(fixture_dir) / "sudo" / "sudo.log"
        if not path.is_file():
            return [], errors
        return _parse_sudo_log(
            path.read_text(encoding="utf-8", errors="replace")
        ), errors
    if not SUDO_LOG.is_file():
        return [], errors
    try:
        text = SUDO_LOG.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        errors.append(f"sudo log: {exc}")
        return [], errors
    return _parse_sudo_log(text), errors


def _count_failed_logins(
    *, fixture_dir: str | Path | None, timeout: float
) -> tuple[int, list[str]]:
    errors: list[str] = []
    if fixture_dir:
        path = Path(fixture_dir) / "logs" / "auth.log"
        if not path.is_file():
            return 0, errors
        text = path.read_text(encoding="utf-8", errors="replace")
    else:
        if not AUTH_LOG.is_file():
            return 0, errors
        try:
            text = AUTH_LOG.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"auth log: {exc}")
            return 0, errors
    return len(_FAILED_RE.findall(text)), errors


async def collect(
    context: dict[str, Any] | None = None,
    options: dict[str, Any] | None = None,
) -> AccountOutcome:
    """Collect the account snapshot.

    Returns a :class:`AccountOutcome`. Individual source failures are recorded
    as errors/gaps and never crash collection.
    """
    options = options or {}
    context = context or {}
    fixture_dir = options.get("fixture_dir")
    timeout = float(options.get("timeout_seconds", 30.0))

    errors: list[str] = []
    gaps: list[dict[str, Any]] = []

    try:
        accounts_raw, u_errors = await _collect_users(
            fixture_dir=fixture_dir, timeout=timeout
        )
        errors.extend(u_errors)
    except Exception as exc:
        errors.append(f"users: {type(exc).__name__}: {exc}")
        accounts_raw = []

    try:
        admin_members, a_errors = await _collect_admin_members(
            fixture_dir=fixture_dir, timeout=timeout
        )
        errors.extend(a_errors)
    except Exception as exc:
        errors.append(f"admin_group: {type(exc).__name__}: {exc}")
        admin_members = []

    admin_set = set(admin_members)
    accounts: list[AccountMeta] = []
    for raw in accounts_raw:
        created_recently = _recently_created(raw.get("created"), 30)
        accounts.append(
            AccountMeta(
                username=raw["username"],
                uid=raw.get("uid"),
                gid=raw.get("gid"),
                shell=raw.get("shell") or None,
                home=raw.get("home") or None,
                realname=raw.get("realname") or None,
                account_type=_account_type(raw["username"], raw.get("uid")),
                is_admin=raw["username"] in admin_set,
                created=raw.get("created") or None,
                created_recently=created_recently,
            )
        )

    try:
        ssh_keys_raw, s_errors = await _collect_ssh_keys(
            fixture_dir=fixture_dir,
            timeout=timeout,
            accounts=[a.model_dump() for a in accounts],
        )
        errors.extend(s_errors)
    except Exception as exc:
        errors.append(f"ssh_keys: {type(exc).__name__}: {exc}")
        ssh_keys_raw = []
    ssh_keys = [
        SshKeyMeta(
            username=k["username"],
            fingerprint=k["fingerprint"],
            key_type=k["key_type"],
            comment=k["comment"],
        )
        for k in ssh_keys_raw
    ]

    try:
        enabled, r_errors = await _collect_remote_login(
            fixture_dir=fixture_dir, timeout=timeout
        )
        errors.extend(r_errors)
    except Exception as exc:
        errors.append(f"remote_login: {type(exc).__name__}: {exc}")
        enabled = False
    remote_login = RemoteLoginMeta(enabled=enabled)

    try:
        logins, l_errors = await _collect_logins(
            fixture_dir=fixture_dir, timeout=timeout
        )
        errors.extend(l_errors)
    except Exception as exc:
        errors.append(f"logins: {type(exc).__name__}: {exc}")
        logins = []

    try:
        sessions, ses_errors = await _collect_sessions(
            fixture_dir=fixture_dir, timeout=timeout
        )
        errors.extend(ses_errors)
    except Exception as exc:
        errors.append(f"sessions: {type(exc).__name__}: {exc}")
        sessions = []

    try:
        sudo_entries, su_errors = await _collect_sudo(
            fixture_dir=fixture_dir, timeout=timeout
        )
        errors.extend(su_errors)
    except Exception as exc:
        errors.append(f"sudo: {type(exc).__name__}: {exc}")
        sudo_entries = []

    try:
        failed_count, f_errors = _count_failed_logins(
            fixture_dir=fixture_dir, timeout=timeout
        )
        errors.extend(f_errors)
    except Exception as exc:
        errors.append(f"failed_logins: {type(exc).__name__}: {exc}")
        failed_count = 0

    return AccountOutcome(
        accounts=accounts,
        admin_members=admin_members,
        ssh_keys=ssh_keys,
        remote_login=remote_login,
        logins=[LoginEntry(**e) for e in logins],
        sudo_entries=[SudoEntry(**e) for e in sudo_entries],
        sessions=[SessionEntry(**e) for e in sessions],
        failed_login_count=failed_count,
        gaps=gaps,
        errors=errors,
    )
