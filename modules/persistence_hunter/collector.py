"""PersistenceHunter collection layer (First.md Module 05).

Read-only collection of macOS persistence mechanisms:

* launchd jobs (LaunchAgents / LaunchDaemons across system, gui, and user
  domains)
* cron and ``at`` jobs
* login items
* shell startup files
* system extensions
* configuration profiles

Nothing is unloaded, modified, or deleted. Collection supports live execution
through the shared subprocess runner and fixture-based execution for tests.

All subprocess execution uses argument arrays via the shared runner
(:mod:`core.execution.subprocess_runner`) with timeouts and bounded output.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import plistlib
import re
import stat
from collections import Counter
from datetime import UTC
from pathlib import Path
from typing import Any

from core.execution.subprocess_runner import run_command

from .models import (
    CodeSigningInfo,
    CronEntry,
    ExecutableMeta,
    FileMetadata,
    LaunchdItem,
    PersistenceOutcome,
)

HOME = Path.home()

LAUNCHD_DOMAIN_DIRS = {
    "system": [
        "/Library/LaunchDaemons",
        "/System/Library/LaunchDaemons",
    ],
    "gui": [
        "/Library/LaunchAgents",
        "/System/Library/LaunchAgents",
    ],
    "user": [
        "~/Library/LaunchAgents",
    ],
}

CRON_PATHS = ["/etc/crontab", "/usr/lib/cron/tabs"]
ATQ_COMMAND = ["/usr/bin/atq"]
LOGIN_ITEM_SCRIPT = (
    'tell application "System Events" to get the name of every login item'
)
SHELL_STARTUP_FILES = [
    "/etc/profile",
    "/etc/bashrc",
    "/etc/zshrc",
    "~/.zshrc",
    "~/.bash_profile",
    "~/.profile",
]

_CODESIGN_EXIT_RE = re.compile(r"^EXIT_CODE=(\d+)\s*$")
_TEMP_DIR_RE = re.compile(
    r"^/(?:tmp|private/var/folders)/|^/Users/[^/]+/(?:Downloads|Desktop|Documents|Library|tmp)/"
)
_TIME_FIELD_RE = re.compile(r"^[\d,*/-]+$")
_SHELL_STARTUP_REFERENCE_RE = re.compile(r"(?:source|\.|exec)\s+([^ \t;|&<>()\n]+)")


def _utc_now() -> str:
    from datetime import datetime

    return datetime.now(UTC).isoformat()


def _expand(path: str) -> Path:
    return Path(os.path.expanduser(path))


def _safe_cache_key(path: str) -> str:
    return path.replace("/", "__").replace(":", "_")


def _domain_for_path(path: Path) -> str:
    """Classify a launchd plist path into its launchd domain.

    ``system``: /Library/LaunchDaemons and /System/Library/LaunchDaemons.
    ``gui``: /Library/LaunchAgents and /System/Library/LaunchAgents
    (machine-wide per-user session agents).
    ``user``: ~/Library/LaunchAgents.
    ``other``: anything else (used by fixtures and unusual locations).
    """
    path_str = str(path)
    home_agents = str(HOME.joinpath("Library", "LaunchAgents"))
    if home_agents in path_str:
        return "user"
    # Agents are gui-domain even under /System/Library; classifying them as
    # system made identical agent/daemon labels look like duplicates.
    if "/Library/LaunchAgents" in path_str:
        return "gui"
    if (
        path_str.startswith("/Library/LaunchDaemons")
        or "/System/Library/LaunchDaemons" in path_str
    ):
        return "system"
    return "other"


def _file_metadata(path: Path) -> FileMetadata:
    """Owner/permission metadata for one file without following symlinks."""
    try:
        st = os.lstat(path)
    except OSError:
        return FileMetadata()
    try:
        import grp
        import pwd

        try:
            owner_user = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            owner_user = str(st.st_uid)
        try:
            owner_group = grp.getgrgid(st.st_gid).gr_name
        except KeyError:
            owner_group = str(st.st_gid)
    except Exception:
        owner_user = str(st.st_uid)
        owner_group = str(st.st_gid)
    return FileMetadata(
        uid=st.st_uid,
        gid=st.st_gid,
        owner=owner_user,
        group=owner_group,
        mode=stat.filemode(st.st_mode),
        octal=f"{stat.S_IMODE(st.st_mode):04o}",
        world_writable=bool(st.st_mode & stat.S_IWOTH),
        owned_by_root=st.st_uid == 0,
        size=st.st_size,
    )


def _read_plist(path: Path) -> dict[str, Any] | None:
    """Read one property list, returning None on any malformed/unreadable input."""
    try:
        with path.open("rb") as handle:
            loaded = plistlib.load(handle)
        return loaded if isinstance(loaded, dict) else None
    except Exception:
        return None


def _parse_codesign_output(text: str, executable: str) -> CodeSigningInfo:
    """Parse ``codesign -dv --verbose=4`` output (or synthetic fixture text).

    Fixture format: an optional leading ``EXIT_CODE=<n>`` line followed by the
    ``codesign -dv`` output. Pure function: easy to test without a live Mac.
    """
    exit_code = 0
    lines = text.splitlines()
    if lines:
        match = _CODESIGN_EXIT_RE.match(lines[0].strip())
        if match:
            try:
                exit_code = int(match.group(1))
            except ValueError:
                exit_code = 0
            lines = lines[1:]
    output = "\n".join(lines)
    if exit_code != 0:
        return CodeSigningInfo(
            signed=False, status="unsigned", error=f"codesign exit {exit_code}"
        )
    team_id: str | None = None
    identifier: str | None = None
    authorities: list[str] = []
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("TeamID="):
            value = line.split("=", 1)[1].strip()
            team_id = value or None
        elif line.startswith("Identifier="):
            value = line.split("=", 1)[1].strip()
            identifier = value or None
        elif line.startswith("Authority="):
            value = line.split("=", 1)[1].strip()
            if value:
                authorities.append(value)
    joined = " ".join(authorities)
    low = (joined + " " + output).lower()
    if "developer id" in low:
        signer = "developer_id"
    elif "apple" in low:
        signer = "apple"
    elif "ad-hoc" in low or "adhoc" in low:
        signer = "ad_hoc"
    elif authorities:
        signer = "unknown"
    else:
        signer = "none"
    return CodeSigningInfo(
        signed=True,
        status="signed",
        signer=signer,
        team_id=team_id,
        signing_identifier=identifier,
        authorities=authorities,
    )


def _parse_spctl_output(text: str) -> bool:
    """Return True when ``spctl --assess`` reports the executable as accepted."""
    return "accepted" in text.lower()


def _sha256_file(path: Path) -> str:
    """Stream the SHA-256 hex digest of a file in 1 MiB chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _extract_executable(plist: dict[str, Any]) -> tuple[str | None, list[str]]:
    """Identify the configured executable: ``Program`` or the first
    ``ProgramArgument``. Never treats every argument as an executable path."""

    args = plist.get("ProgramArguments")
    if isinstance(args, list) and args:
        first = args[0]
        if isinstance(first, str) and first:
            return first, [str(arg) for arg in args[1:]]
    program = plist.get("Program")
    if isinstance(program, str) and program:
        return program, []
    return None, []


# launchd permits bare command names in ProgramArguments and resolves them
# against standard system directories. Treating them as paths relative to the
# current working directory produced false "missing executable" findings.
_LAUNCHD_EXECUTABLE_DIRS = (
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
    "/usr/libexec",
)


def _resolve_launchd_executable(executable: str | None) -> str | None:
    if not executable or os.path.isabs(executable):
        return executable
    for directory in _LAUNCHD_EXECUTABLE_DIRS:
        candidate = os.path.join(directory, executable)
        if os.path.isfile(candidate):
            return candidate
    return executable


def _launchd_keys(plist: dict[str, Any]) -> dict[str, Any]:
    limit_load = plist.get("LimitLoadToSessionType")
    if not isinstance(limit_load, str):
        limit_load = None
    return {
        "run_at_load": bool(plist.get("RunAtLoad")),
        "keep_alive": bool(plist.get("KeepAlive")),
        "on_demand": bool(plist.get("OnDemand")),
        "limit_load_to_session_type": limit_load,
        "start_interval": plist.get("StartInterval"),
    }


async def _codesign_for(
    executable: str | None,
    *,
    fixture_dir: str | Path | None,
    timeout: float,
) -> CodeSigningInfo:
    """Return code-signing metadata for one executable."""
    if not executable:
        return CodeSigningInfo()
    if fixture_dir:
        path = Path(fixture_dir) / "codesign" / f"{_safe_cache_key(executable)}.txt"
        if not path.is_file():
            return CodeSigningInfo(signed=False, status="unknown", error="no fixture")
        return _parse_codesign_output(
            path.read_text(encoding="utf-8", errors="replace"), executable
        )
    result = await run_command(
        ["/usr/bin/codesign", "-dv", "--verbose=4", executable],
        timeout=timeout,
        max_output=65536,
    )
    if result.error or result.exit_code is None:
        return CodeSigningInfo(
            signed=False, status="unknown", error=result.error or "codesign failed"
        )
    if result.exit_code != 0:
        return CodeSigningInfo(
            signed=False, status="unsigned", error=f"codesign exit {result.exit_code}"
        )
    return _parse_codesign_output(result.stdout + "\n" + result.stderr, executable)


async def _notarized_for(
    executable: str | None,
    *,
    fixture_dir: str | Path | None,
    timeout: float,
) -> bool:
    """Return True when Gatekeeper reports the executable as accepted."""
    if not executable:
        return False
    if fixture_dir:
        path = Path(fixture_dir) / "spctl" / f"{_safe_cache_key(executable)}.txt"
        if not path.is_file():
            return False
        return _parse_spctl_output(path.read_text(encoding="utf-8", errors="replace"))
    result = await run_command(
        ["/usr/sbin/spctl", "--assess", "--type", "execute", "--verbose=4", executable],
        timeout=timeout,
        max_output=4096,
    )
    return _parse_spctl_output(result.stdout + "\n" + result.stderr)


def _load_missing_executables(fixture_dir: str | Path) -> set[str]:
    """Return executable paths the fixture scenario treats as missing."""
    path = Path(fixture_dir) / "missing_executables.txt"
    if not path.is_file():
        return set()
    return {
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip()
    }


def _parse_launchctl_list(text: str) -> dict[str, dict[str, str | None]]:
    """Parse ``launchctl list`` output into ``{label: {pid, status}}``."""
    jobs: dict[str, dict[str, str | None]] = {}
    for line in text.splitlines():
        line = line.rstrip("\n")
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        pid, status, label = parts[0].strip(), parts[1].strip(), parts[2].strip()
        if not label:
            continue
        jobs[label] = {"pid": pid if pid != "-" else None, "status": status}
    return jobs


async def _collect_launchctl(
    *, fixture_dir: str | Path | None, timeout: float
) -> tuple[dict[str, dict[str, str | None]], list[str]]:
    errors: list[str] = []
    if fixture_dir:
        path = Path(fixture_dir) / "launchctl_list.txt"
        if not path.is_file():
            return {}, errors
        return _parse_launchctl_list(
            path.read_text(encoding="utf-8", errors="replace")
        ), errors
    result = await run_command(
        ["/bin/launchctl", "list"], timeout=timeout, max_output=1_048_576
    )
    if result.error:
        errors.append(f"launchctl list unavailable: {result.error}")
        return {}, errors
    if result.exit_code != 0:
        errors.append(
            f"launchctl list exited {result.exit_code}: {result.stderr.strip()}"
        )
        return {}, errors
    return _parse_launchctl_list(result.stdout), errors


def _parse_cron_commands(content: str) -> list[dict[str, Any]]:
    """Extract executable references from crontab content.

    Crontab lines hold five time fields, an optional user field (system
    crontabs), then the command. The first path-like token of the command is
    the configured executable.
    """
    commands: list[dict[str, Any]] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "@")):
            continue
        tokens = line.split()
        start = 0
        if len(tokens) > 5 and _TIME_FIELD_RE.match(tokens[0] or ""):
            start = 5
            if (
                len(tokens) > start
                and not tokens[start].startswith("/")
                and not tokens[start].startswith("./")
                and not tokens[start].startswith("~")
            ):
                start = 6  # system crontab user field
        command_tokens = tokens[start:]
        if not command_tokens:
            continue
        command = " ".join(command_tokens)
        executable_path: str | None = None
        for token in command_tokens:
            if token.startswith(("/", "./", "~")):
                executable_path = os.path.expanduser(token)
                break
        commands.append(
            {
                "command": command,
                "executable_path": executable_path,
                "args": (
                    command_tokens[1:] if executable_path else list(command_tokens)
                ),
            }
        )
    return commands


async def _collect_cron(
    *, fixture_dir: str | Path | None, timeout: float
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    if fixture_dir:
        path = Path(fixture_dir) / "crontab.txt"
        if path.is_file():
            entries.append(
                {
                    "source_path": str(path),
                    "source_type": "crontab",
                    "content": path.read_text(encoding="utf-8", errors="replace"),
                }
            )
        return entries
    for path_str in CRON_PATHS:
        path = _expand(path_str)
        if not path.is_file():
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        entries.append(
            {
                "source_path": str(path),
                "source_type": "crontab",
                "content": content,
            }
        )
    result = await run_command(
        ["/usr/bin/crontab", "-l"], timeout=timeout, max_output=65536
    )
    if result.succeeded:
        entries.append(
            {
                "source_path": "crontab -l (current user)",
                "source_type": "crontab",
                "content": result.stdout,
            }
        )
    return entries


async def _collect_at(
    *, fixture_dir: str | Path | None, timeout: float
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    if fixture_dir:
        base = Path(fixture_dir) / "at_jobs"
        atq_path = Path(fixture_dir) / "atq.txt"
        jobs: list[str] = []
        if atq_path.is_file():
            for line in atq_path.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines():
                line = line.strip()
                if line:
                    jobs.append(line.split()[0])
        for job in jobs:
            job_path = base / f"{job}.txt"
            if job_path.is_file():
                entries.append(
                    {
                        "source_path": f"at job {job}",
                        "source_type": "at",
                        "content": job_path.read_text(
                            encoding="utf-8", errors="replace"
                        ),
                        "job": job,
                    }
                )
        return entries
    result = await run_command(ATQ_COMMAND, timeout=timeout, max_output=65536)
    if result.succeeded:
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            job = line.split()[0]
            entries.append(
                {
                    "source_path": f"at job {job}",
                    "source_type": "at",
                    "content": line,
                    "job": job,
                }
            )
    return entries


async def _collect_login_items(
    *, fixture_dir: str | Path | None, timeout: float
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    if fixture_dir:
        path = Path(fixture_dir) / "login_items.txt"
        if path.is_file():
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                name = line.strip()
                if name:
                    items.append({"name": name, "source_path": f"login_item:{name}"})
        return items
    result = await run_command(
        ["/usr/bin/osascript", "-e", LOGIN_ITEM_SCRIPT],
        timeout=timeout,
        max_output=65536,
    )
    if result.succeeded:
        for name in result.stdout.split(","):
            name = name.strip()
            if name:
                items.append({"name": name, "source_path": f"login_item:{name}"})
    return items


async def _collect_shell_startup(
    *, fixture_dir: str | Path | None, timeout: float
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    if fixture_dir:
        base = Path(fixture_dir) / "shell_startup"
        if base.is_dir():
            for path in sorted(base.iterdir()):
                if path.is_file():
                    try:
                        content = path.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    entries.append(
                        {
                            "source_path": str(path),
                            "source_type": "shell_startup",
                            "content": content,
                            "references": _SHELL_STARTUP_REFERENCE_RE.findall(content),
                        }
                    )
        return entries
    for path_str in SHELL_STARTUP_FILES:
        path = _expand(path_str)
        if not path.is_file():
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        entries.append(
            {
                "source_path": str(path),
                "source_type": "shell_startup",
                "content": content,
                "references": _SHELL_STARTUP_REFERENCE_RE.findall(content),
            }
        )
    return entries


def _parse_system_extensions(text: str) -> list[dict[str, Any]]:
    extensions: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.lower().startswith("extension id"):
            continue
        tokens = line.split()
        if not tokens:
            continue
        extension_id = tokens[0]
        team_id: str | None = None
        if len(tokens) > 1 and re.fullmatch(r"[A-Z0-9]{10}", tokens[1] or ""):
            team_id = tokens[1]
        state = tokens[-1] if tokens[-1] in {"activated", "deactivated"} else "unknown"
        extensions.append(
            {
                "extension_id": extension_id,
                "team_id": team_id,
                "state": state,
                "raw": line,
            }
        )
    return extensions


async def _collect_system_extensions(
    *, fixture_dir: str | Path | None, timeout: float
) -> list[dict[str, Any]]:
    if fixture_dir:
        path = Path(fixture_dir) / "system_extensions.txt"
        if not path.is_file():
            return []
        return _parse_system_extensions(
            path.read_text(encoding="utf-8", errors="replace")
        )
    result = await run_command(
        ["/usr/bin/systemextensionsctl", "list"], timeout=timeout, max_output=65536
    )
    if result.succeeded:
        return _parse_system_extensions(result.stdout)
    return []


async def _collect_profiles(
    *, fixture_dir: str | Path | None, timeout: float
) -> list[dict[str, Any]]:
    if fixture_dir:
        path = Path(fixture_dir) / "profiles.txt"
        if not path.is_file():
            return []
        try:
            data = plistlib.loads(path.read_bytes())
        except Exception:
            return []
        return data if isinstance(data, list) else [data]
    result = await run_command(
        ["/usr/bin/profiles", "show", "-type", "configuration", "-o", "stdout"],
        timeout=timeout,
        max_output=1_048_576,
    )
    if not result.succeeded:
        return []
    try:
        data = plistlib.loads(result.stdout.encode("utf-8", errors="replace"))
    except Exception:
        return []
    return data if isinstance(data, list) else [data]


def _parse_ps_running(text: str) -> list[dict[str, str]]:
    processes: list[dict[str, str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 2)
        if len(parts) < 2:
            continue
        pid, comm = parts[0], parts[1]
        args = parts[2] if len(parts) > 2 else ""
        processes.append({"pid": pid, "comm": comm, "args": args})
    return processes


async def _collect_running(
    *, fixture_dir: str | Path | None, timeout: float
) -> list[dict[str, str]]:
    if fixture_dir:
        path = Path(fixture_dir) / "ps.txt"
        if not path.is_file():
            return []
        return _parse_ps_running(path.read_text(encoding="utf-8", errors="replace"))
    result = await run_command(
        ["/bin/ps", "-axww", "-o", "pid=,comm=,args="],
        timeout=timeout,
        max_output=1_048_576,
    )
    if result.succeeded:
        return _parse_ps_running(result.stdout)
    return []


def _is_running(
    executable_path: str | None, label: str, processes: list[dict[str, str]]
) -> bool:
    if not executable_path:
        return False
    base = Path(executable_path).name
    for process in processes:
        args = process.get("args", "")
        if executable_path in args:
            return True
        if base and base == process.get("comm", ""):
            return True
    return False


# A macOS host has ~850 launchd plists. Each invokes codesign and, for signed
# executables, spctl (~1s each when run serially). Concurrent assessment keeps
# the snapshot within the module timeout while preserving deterministic order.
LAUNCHD_CONCURRENCY = 16


async def _collect_launchd(
    *,
    fixture_dir: str | Path | None,
    timeout: float,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    items: list[dict[str, Any]] = []
    dir_errors: list[dict[str, str]] = []
    jobs: list[tuple[Path, str]] = []

    if fixture_dir:
        base = Path(fixture_dir) / "plists"
        if base.is_dir():
            for plist_path in sorted(base.rglob("*.plist")):
                relative = plist_path.relative_to(base)
                domain = (
                    relative.parts[0]
                    if relative.parts and relative.parts[0] in LAUNCHD_DOMAIN_DIRS
                    else "other"
                )
                jobs.append((plist_path, domain))
    else:
        for domain, dirs in LAUNCHD_DOMAIN_DIRS.items():
            for dir_path in dirs:
                directory = _expand(dir_path)
                if not directory.is_dir():
                    continue
                try:
                    entries = sorted(directory.glob("*.plist"))
                except OSError as exc:
                    dir_errors.append(
                        {
                            "resource": str(directory),
                            "reason": f"cannot list directory: {exc}",
                            "required_permission": "root",
                        }
                    )
                    continue
                jobs.extend((plist_path, domain) for plist_path in entries)

    semaphore = asyncio.Semaphore(LAUNCHD_CONCURRENCY)

    async def _build(plist_path: Path, domain: str) -> dict[str, Any]:
        async with semaphore:
            return await _build_launchd_item(
                plist_path, domain, fixture_dir=fixture_dir, timeout=timeout
            )

    # gather() preserves input order, so results stay deterministic even
    # though the expensive signature checks run concurrently.
    items = list(
        await asyncio.gather(*[_build(path, domain) for path, domain in jobs])
    )
    return items, dir_errors


async def _build_launchd_item(
    plist_path: Path,
    domain: str,
    *,
    fixture_dir: str | Path | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    plist = _read_plist(plist_path) or {}
    label = str(plist.get("Label") or plist_path.stem)
    executable_path, executable_args = _extract_executable(plist)
    executable_path = _resolve_launchd_executable(executable_path)
    disabled = bool(plist.get("Disabled"))
    condition = bool(
        plist.get("OnDemand")
        or plist.get("LimitLoadToSessionType")
        or plist.get("StartInterval")
        or plist.get("StartCalendarInterval")
    )

    exists = False
    sha256: str | None = None
    if executable_path:
        if fixture_dir:
            missing = _load_missing_executables(fixture_dir)
            exists = executable_path not in missing
        else:
            path = Path(executable_path)
            exists = path.is_file()
            if exists:
                try:
                    sha256 = _sha256_file(path)
                except OSError:
                    sha256 = None

    code_signing = await _codesign_for(
        executable_path, fixture_dir=fixture_dir, timeout=timeout
    )
    notarized = False
    if executable_path and code_signing.signed:
        notarized = await _notarized_for(
            executable_path, fixture_dir=fixture_dir, timeout=timeout
        )
    if notarized:
        code_signing.notarized = True

    return {
        "domain": domain,
        "source_path": str(plist_path),
        "source_type": "launchd_plist",
        "label": label,
        "plist": plist,
        "metadata": _file_metadata(plist_path),
        "configured": True,
        "loaded": False,
        "running": False,
        "enabled": not disabled,
        "condition": condition,
        "executable": {
            "path": executable_path,
            "args": executable_args,
            "exists": exists,
            "sha256": sha256,
        },
        "code_signing": code_signing.model_dump(),
        "launchd": _launchd_keys(plist),
    }


async def collect(
    context: dict[str, Any] | None = None,
    options: dict[str, Any] | None = None,
) -> PersistenceOutcome:
    """Collect all configured persistence sources.

    Returns a :class:`PersistenceOutcome`. Individual source failures are
    recorded as errors/gaps and never crash collection.
    """
    options = options or {}
    context = context or {}
    fixture_dir = options.get("fixture_dir")
    timeout = float(options.get("timeout_seconds", 30.0))
    sources = set(
        options.get(
            "sources",
            [
                "launchd_plists",
                "launchctl_list",
                "cron",
                "at",
                "login_items",
                "shell_startup",
                "system_extensions",
                "configuration_profiles",
                "running_process_match",
            ],
        )
    )

    gaps: list[dict[str, Any]] = []
    errors: list[str] = []
    items: list[dict[str, Any]] = []

    # ------------------------------------------------------------------ launchd plists
    if "launchd_plists" in sources:
        try:
            launchd_items, dir_errors = await _collect_launchd(
                fixture_dir=fixture_dir, timeout=timeout
            )
            items.extend(launchd_items)
            gaps.extend(dir_errors)
        except Exception as exc:
            errors.append(f"launchd_plists: {type(exc).__name__}: {exc}")

    # ------------------------------------------------------------------ launchctl (loaded jobs)
    launchctl_jobs: dict[str, dict[str, str | None]] = {}
    if "launchctl_list" in sources:
        try:
            launchctl_jobs, l_errors = await _collect_launchctl(
                fixture_dir=fixture_dir, timeout=timeout
            )
            errors.extend(l_errors)
        except Exception as exc:
            errors.append(f"launchctl_list: {type(exc).__name__}: {exc}")

    # ------------------------------------------------------------------ running processes (for loaded->running match)
    running: list[dict[str, str]] = []
    if "running_process_match" in sources:
        try:
            running = await _collect_running(fixture_dir=fixture_dir, timeout=timeout)
        except Exception as exc:
            errors.append(f"running_process_match: {type(exc).__name__}: {exc}")

    # Merge loaded/running state and duplicate-label detection into each item.
    label_domain_counts = Counter((it["label"], it["domain"]) for it in items)
    for item in items:
        item["loaded"] = item["label"] in launchctl_jobs
        if item["label"] in launchctl_jobs:
            item["launched_pid"] = launchctl_jobs[item["label"]]["pid"]
        item["running"] = _is_running(
            item.get("executable", {}).get("path"), item["label"], running
        )
        item["persistence"] = {
            "configured": True,
            "loaded": item["loaded"],
            "running": item["running"],
            "enabled": item["enabled"],
            "condition": item["condition"],
            "duplicate_label": label_domain_counts[(item["label"], item["domain"])] > 1,
        }

    # ------------------------------------------------------------------ cron
    cron_entries: list[CronEntry] = []
    if "cron" in sources:
        try:
            raw_cron = await _collect_cron(fixture_dir=fixture_dir, timeout=timeout)
            missing = _load_missing_executables(fixture_dir) if fixture_dir else set()
            for entry in raw_cron:
                commands = _parse_cron_commands(entry["content"])
                executable_path: str | None = None
                executable_args: list[str] = []
                exists = False
                if commands:
                    executable_path = commands[0].get("executable_path")
                    executable_args = commands[0].get("args", [])
                    if executable_path:
                        if fixture_dir:
                            exists = executable_path not in missing
                        else:
                            exists = Path(executable_path).is_file()
                cron_entries.append(
                    CronEntry(
                        source_path=entry["source_path"],
                        source_type=entry["source_type"],
                        content=entry["content"],
                        commands=commands,
                        executable=ExecutableMeta(
                            path=executable_path,
                            args=executable_args,
                            exists=exists,
                        ),
                        persistence={
                            "configured": True,
                            "loaded": False,
                            "running": False,
                            "enabled": True,
                            "condition": False,
                            "duplicate_label": False,
                        },
                    )
                )
        except Exception as exc:
            errors.append(f"cron: {type(exc).__name__}: {exc}")

    # ------------------------------------------------------------------ at jobs
    at_entries: list[CronEntry] = []
    if "at" in sources:
        try:
            raw_at = await _collect_at(fixture_dir=fixture_dir, timeout=timeout)
            missing = _load_missing_executables(fixture_dir) if fixture_dir else set()
            for entry in raw_at:
                commands = _parse_cron_commands(entry["content"])
                executable_path = (
                    commands[0].get("executable_path") if commands else None
                )
                executable_args = commands[0].get("args", []) if commands else []
                exists = False
                if executable_path:
                    if fixture_dir:
                        exists = executable_path not in missing
                    else:
                        exists = Path(executable_path).is_file()
                at_entries.append(
                    CronEntry(
                        source_path=entry["source_path"],
                        source_type="at",
                        content=entry["content"],
                        commands=commands,
                        executable=ExecutableMeta(
                            path=executable_path,
                            args=executable_args,
                            exists=exists,
                        ),
                        persistence={
                            "configured": True,
                            "loaded": False,
                            "running": False,
                            "enabled": True,
                            "condition": False,
                            "duplicate_label": False,
                        },
                    )
                )
        except Exception as exc:
            errors.append(f"at: {type(exc).__name__}: {exc}")

    # ------------------------------------------------------------------ login items
    login_items: list[dict[str, Any]] = []
    if "login_items" in sources:
        try:
            login_items = await _collect_login_items(
                fixture_dir=fixture_dir, timeout=timeout
            )
        except Exception as exc:
            errors.append(f"login_items: {type(exc).__name__}: {exc}")

    # ------------------------------------------------------------------ shell startup files
    shell_startup: list[dict[str, Any]] = []
    if "shell_startup" in sources:
        try:
            shell_startup = await _collect_shell_startup(
                fixture_dir=fixture_dir, timeout=timeout
            )
        except Exception as exc:
            errors.append(f"shell_startup: {type(exc).__name__}: {exc}")

    # ------------------------------------------------------------------ system extensions
    system_extensions: list[dict[str, Any]] = []
    if "system_extensions" in sources:
        try:
            system_extensions = await _collect_system_extensions(
                fixture_dir=fixture_dir, timeout=timeout
            )
        except Exception as exc:
            errors.append(f"system_extensions: {type(exc).__name__}: {exc}")

    # ------------------------------------------------------------------ configuration profiles
    profiles: list[dict[str, Any]] = []
    if "configuration_profiles" in sources:
        try:
            profiles = await _collect_profiles(fixture_dir=fixture_dir, timeout=timeout)
        except Exception as exc:
            errors.append(f"configuration_profiles: {type(exc).__name__}: {exc}")

    return PersistenceOutcome(
        items=[LaunchdItem(**item) for item in items],
        cron=cron_entries,
        at_jobs=at_entries,
        login_items=login_items,
        shell_startup=shell_startup,
        system_extensions=system_extensions,
        profiles=profiles,
        gaps=gaps,
        errors=errors,
    )
