"""ProcHunter collection layer (First.md Module 02).

Read-only process enumeration through ``/bin/ps``:

* PID, PPID, UID, GID, user/group, comm, executable path and arguments
* Start time, CPU and memory consumption
* Per-executable code signing, Team ID, notarization and SHA-256

Nothing is killed or modified. Collection supports live execution through the
shared subprocess runner (:mod:`core.execution.subprocess_runner`) with timeouts
and bounded output, plus fixture-based execution for tests.

All subprocess execution uses argument arrays only (never ``shell=True``).
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import os
import pwd
import re
from pathlib import Path
from typing import Any

from core.execution.subprocess_runner import run_command

from .models import CodeSigningInfo, ExecutableMeta, ProcessMeta, ProcessOutcome

PS_COMMAND = [
    "/bin/ps",
    "-axww",
    "-o",
    "pid=,ppid=,uid=,gid=,comm=,etime=,%cpu=,%mem=,args=",
]
ATQ_COMMAND = ["/usr/bin/atq"]
_CODESIGN_EXIT_RE = re.compile(r"^EXIT_CODE=(\d+)\s*$")
_NUMERIC_RE = re.compile(r"^-?\d+(\.\d+)?$")
_PS_FIELD_COUNT = 8  # pid ppid uid gid comm etime cpu mem ; args is the rest

HOME = Path.home()


def _utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat()


def _expand(path: str) -> Path:
    return Path(os.path.expanduser(path))


def _safe_cache_key(path: str) -> str:
    return path.replace("/", "__").replace(":", "_")


def _parse_ps_line(line: str) -> dict[str, Any] | None:
    """Parse one ``ps -o pid=,ppid=,uid=,gid=,comm=,etime=,%cpu=,%mem=,args=`` line.

    The first eight fields are whitespace-delimited scalars; ``args`` is the
    remainder of the line so arguments containing spaces survive.
    """
    parts = line.split(None, _PS_FIELD_COUNT)
    if len(parts) < _PS_FIELD_COUNT + 1:
        return None
    pid, ppid, uid, gid, comm, etime, cpu, mem, args = parts
    try:
        pid_i = int(pid)
    except ValueError:
        return None

    def _num(value: str) -> float | int | None:
        if not _NUMERIC_RE.match(value or ""):
            return None
        try:
            f = float(value)
        except ValueError:
            return None
        return int(f) if f.is_integer() else f

    start_time: str | None = None
    etime_sec = _parse_etime_seconds(etime)
    if etime_sec:
        start_time = (
            datetime.datetime.now(datetime.UTC)
            - datetime.timedelta(seconds=etime_sec)
        ).isoformat()

    command_tokens = args.split()
    executable = command_tokens[0] if command_tokens else None

    return {
        "pid": pid_i,
        "ppid": _num(ppid),
        "uid": _num(uid),
        "gid": _num(gid),
        "name": comm or None,
        "path": executable,
        "args": command_tokens[1:] if executable else list(command_tokens),
        "start_time": start_time,
        "cpu_percent": _num(cpu),
        "mem_bytes": _num(mem),
    }


def _parse_etime_seconds(value: str) -> float:
    """Parse a ``ps -o etime=`` value (``[[DD-]HH:]MM:SS``) into seconds."""
    value = value.strip()
    if not value:
        return 0.0
    days = 0
    if "-" in value:
        days_part, value = value.split("-", 1)
        try:
            days = int(days_part)
        except ValueError:
            days = 0
    parts = value.split(":")
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return 0.0
    if len(nums) == 3:
        hours, minutes, seconds = nums
    elif len(nums) == 2:
        hours, minutes, seconds = 0, nums[0], nums[1]
    elif len(nums) == 1:
        hours, minutes, seconds = 0, 0, nums[0]
    else:
        return 0.0
    return (days * 86400) + (hours * 3600) + (minutes * 60) + seconds


def _to_int(value: Any) -> int | None:
    """Coerce a numeric value to int, returning ``None`` when not numeric."""
    if value is None:
        return None
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _resolve_user(uid: int | None) -> str | None:
    if uid is None:
        return None
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _resolve_group(gid: int | None) -> str | None:
    if gid is None:
        return None
    try:
        import grp

        return grp.getgrgid(gid).gr_name
    except (KeyError, ImportError):
        return str(gid)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _parse_codesign_output(text: str, executable: str) -> CodeSigningInfo:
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
    if exit_code != 0:
        return CodeSigningInfo(
            signed=False, status="unsigned", error=f"codesign exit {exit_code}"
        )
    team_id: str | None = None
    identifier: str | None = None
    authorities: list[str] = []
    for line in lines:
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
    low = (joined + " " + "\n".join(lines)).lower()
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
    return "accepted" in text.lower()


async def _codesign_for(
    executable: str | None,
    *,
    fixture_dir: str | Path | None,
    timeout: float,
) -> CodeSigningInfo:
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
    path = Path(fixture_dir) / "missing_executables.txt"
    if not path.is_file():
        return set()
    return {
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip()
    }


async def _collect_ps(
    *, fixture_dir: str | Path | None, timeout: float
) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    processes: list[dict[str, Any]] = []
    if fixture_dir:
        path = Path(fixture_dir) / "ps.txt"
        if not path.is_file():
            return processes, errors
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    else:
        result = await run_command(PS_COMMAND, timeout=timeout, max_output=2_000_000)
        if result.error:
            errors.append(f"ps unavailable: {result.error}")
            return processes, errors
        if result.exit_code != 0:
            errors.append(f"ps exited {result.exit_code}: {result.stderr.strip()}")
            return processes, errors
        lines = result.stdout.splitlines()

    now = datetime.datetime.now(datetime.UTC)
    for line in lines:
        line = line.strip()
        if not line:
            continue
        parsed = _parse_ps_line(line)
        if not parsed:
            continue
        parts = line.split(None, _PS_FIELD_COUNT)
        etime_raw = parts[5] if len(parts) > 5 else "0"
        etime_sec = _parse_etime_seconds(etime_raw)
        parsed["start_time"] = (
            now - datetime.timedelta(seconds=etime_sec)
        ).isoformat()
        parsed["user"] = _resolve_user(parsed.get("uid"))
        parsed["group"] = _resolve_group(parsed.get("gid"))
        processes.append(parsed)
    return processes, errors


async def collect(
    context: dict[str, Any] | None = None,
    options: dict[str, Any] | None = None,
) -> ProcessOutcome:
    """Collect the process snapshot.

    Returns a :class:`ProcessOutcome`. Individual failures are recorded as
    errors and never crash collection.
    """
    options = options or {}
    context = context or {}
    fixture_dir = options.get("fixture_dir")
    timeout = float(options.get("timeout_seconds", 30.0))

    errors: list[str] = []
    processes: list[ProcessMeta] = []
    executables: dict[str, ExecutableMeta] = {}
    gaps: list[dict[str, Any]] = []

    if fixture_dir:
        missing = _load_missing_executables(fixture_dir)
    else:
        missing = set()

    try:
        raw, ps_errors = await _collect_ps(fixture_dir=fixture_dir, timeout=timeout)
        errors.extend(ps_errors)
        for parsed in raw:
            proc = ProcessMeta(
                pid=parsed["pid"],
                ppid=parsed.get("ppid"),
                uid=parsed.get("uid"),
                gid=parsed.get("gid"),
                user=parsed.get("user"),
                group=parsed.get("group"),
                name=parsed.get("name"),
                path=parsed.get("path"),
                args=parsed.get("args", []),
                start_time=parsed.get("start_time"),
                cpu_percent=parsed.get("cpu_percent"),
                mem_bytes=_to_int(parsed.get("mem_bytes")),
            )
            processes.append(proc)
            if proc.path and proc.path not in executables:
                exists = (
                    proc.path not in missing
                    if fixture_dir
                    else Path(proc.path).is_file()
                )
                sha256: str | None = None
                if exists and not fixture_dir:
                    try:
                        sha256 = _sha256_file(Path(proc.path))
                    except OSError:
                        sha256 = None
                executables[proc.path] = ExecutableMeta(
                    path=proc.path, args=proc.args, exists=exists, sha256=sha256
                )
    except Exception as exc:
        errors.append(f"ps: {type(exc).__name__}: {exc}")

    # Code signing per unique executable. spctl costs ~1s per binary when run
    # serially; a bounded pool keeps the snapshot fast without flooding the
    # Gatekeeper daemon. gather() preserves deterministic ordering.
    semaphore = asyncio.Semaphore(16)

    async def _inspect(meta: ExecutableMeta) -> tuple[str, CodeSigningInfo]:
        async with semaphore:
            try:
                info = await _codesign_for(
                    meta.path, fixture_dir=fixture_dir, timeout=timeout
                )
                if info.signed and meta.path not in missing:
                    info.notarized = await _notarized_for(
                        meta.path, fixture_dir=fixture_dir, timeout=timeout
                    )
                return meta.path, info
            except Exception as exc:
                errors.append(f"codesign {meta.path}: {type(exc).__name__}: {exc}")
                return meta.path, CodeSigningInfo()

    inspected = await asyncio.gather(*[_inspect(m) for m in executables.values()])
    code_signing: dict[str, CodeSigningInfo] = dict(inspected)

    return ProcessOutcome(
        processes=processes,
        executables=executables,
        code_signing=code_signing,
        gaps=gaps,
        errors=errors,
    )
