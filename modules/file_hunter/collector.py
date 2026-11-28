"""FileHunter file collector (First.md Module 08).

Snapshot collector for suspicious filesystem activity:

- recently created or modified executables
- hidden executables
- suspicious filesystem paths (configurable)
- file permissions and ownership
- symbolic-link analysis (symlinks are never followed)
- Mach-O identification (32-bit, 64-bit, universal)
- script discovery (shebang)
- application bundle integrity
- quarantine attribute inspection (xattr / mdls, read-only)
- SHA-256 hashing
- baseline comparison hook (new / changed / deleted since snapshot)

Read-only: files are never modified, quarantined, or deleted.

Security rules:
- Symlinks are never followed into directories (symlink traversal safety).
- Oversized files are skipped and recorded, never read into memory.
- Malformed Mach-O input is handled without crashing.
- Subprocess execution uses argument arrays via the shared runner.
"""

from __future__ import annotations

import grp
import hashlib
import os
import plistlib
import pwd
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.execution.subprocess_runner import run_command

from .models import FileItem, FileType, ScanOptions

# Mach-O / universal binary magic constants (as stored in file byte order).
_MH_MAGIC = 0xFEEDFACE
_MH_MAGIC_64 = 0xFEEDFACF
_FAT_MAGIC = 0xCAFEBABE
_FAT_CIGAM = 0xCBFAEDFE

_CPU_TYPES = {
    7: "x86",
    0x01000007: "x86_64",
    12: "arm",
    0x01000000: "arm64",
}

_MAX_READ_FOR_ID = 64
_MAX_TRAVERSAL_DEPTH = 10


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _sha256_file(path: Path) -> str:
    """Return the SHA-256 hex digest of a file, streaming in 1 MiB chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_u32_le(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "little")


def _read_u32_be(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "big")


def _cpu_name(cpu_type: int) -> str:
    return _CPU_TYPES.get(cpu_type, f"cpu_type_{cpu_type}")


def identify_file_type(
    path: Path, header: bytes
) -> tuple[FileType, dict[str, Any] | None]:
    """Identify a file's type from its header bytes.

    Returns ``(file_type, macho_info)``. Malformed or unknown input returns
    ``FileType.OTHER`` with ``None`` macho info — never raises.
    """
    macho: dict[str, Any] | None = None
    if len(header) < 4:
        return FileType.OTHER, None

    magic = _read_u32_be(header, 0)

    # Universal binary (fat Mach-O). Java class files also start with
    # 0xCAFEBABE, so confirm by parsing a sane fat header.
    if magic in (_FAT_MAGIC, _FAT_CIGAM):
        if len(header) < 8:
            return FileType.OTHER, None
        reader = _read_u32_be if magic == _FAT_MAGIC else _read_u32_le
        nfat_arch = reader(header, 4)
        if 1 <= nfat_arch <= 32 and len(header) >= 8 + 20 * nfat_arch:
            arches: list[str] = []
            for i in range(nfat_arch):
                off = 8 + 20 * i
                cputype = reader(header, off)
                arches.append(_cpu_name(cputype))
            macho = {
                "executable_type": FileType.UNIVERSAL,
                "architectures": arches,
                "is_universal": True,
            }
            return FileType.UNIVERSAL, macho
        return FileType.OTHER, None

    if magic == _MH_MAGIC_64:
        is_64 = True
    elif magic == _MH_MAGIC:
        is_64 = False
    else:
        return FileType.OTHER, None

    if len(header) < 20:
        return FileType.MACHO_64 if is_64 else FileType.MACHO_32, {
            "executable_type": FileType.MACHO_64 if is_64 else FileType.MACHO_32,
            "parse_error": "header too short to parse fully",
        }

    cputype_be = _read_u32_be(header, 4)
    cputype_le = _read_u32_le(header, 4)
    cputype = cputype_be if cputype_be in _CPU_TYPES else cputype_le
    cpusubtype = (
        _read_u32_be(header, 8) if cputype == cputype_be else _read_u32_le(header, 8)
    )
    filetype = _read_u32_be(header, 12)

    macho = {
        "executable_type": FileType.MACHO_64 if is_64 else FileType.MACHO_32,
        "cpu_type": _cpu_name(cputype),
        "cpu_subtype": f"{cpusubtype}",
        "filetype": f"{filetype}",
    }
    return FileType.MACHO_64 if is_64 else FileType.MACHO_32, macho


def _inspect_bundle(path: Path) -> dict[str, Any]:
    """Inspect an application bundle (.app) without following symlinks."""
    info: dict[str, Any] = {"is_bundle": False, "bundle_issues": []}
    if not path.is_dir() or not path.name.endswith(".app"):
        return info
    info["is_bundle"] = True
    info_plist = path / "Contents" / "Info.plist"
    if not info_plist.is_file():
        info["bundle_issues"].append("missing Contents/Info.plist")
        return info
    try:
        with info_plist.open("rb") as handle:
            plist = plistlib.load(handle)
        info["bundle_identifier"] = plist.get("CFBundleIdentifier")
        info["bundle_executable"] = plist.get("CFBundleExecutable")
        info["bundle_name"] = plist.get("CFBundleName")
        info["bundle_version"] = plist.get("CFBundleShortVersionString")
        executable_name = plist.get("CFBundleExecutable")
        if (
            executable_name
            and not (path / "Contents" / "MacOS" / executable_name).exists()
        ):
            info["bundle_issues"].append(
                f"declared executable not found: {executable_name}"
            )
    except Exception as exc:
        info["bundle_issues"].append(f"plist parse error: {exc}")
    return info


def _detect_embedded_script(header: bytes) -> bool:
    """A file is a script when it begins with a shebang line."""
    try:
        first_line = header.split(b"\n", 1)[0]
        return first_line.startswith(b"#!")
    except Exception:
        return False


def _owner_name(uid: int | None) -> str | None:
    if uid is None:
        return None
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _group_name(gid: int | None) -> str | None:
    if gid is None:
        return None
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def _permission_issues(mode: int) -> list[str]:
    issues: list[str] = []
    if mode & stat.S_IWOTH:
        issues.append("world_writable")
    if mode & stat.S_ISUID:
        issues.append("setuid")
    if mode & stat.S_ISGID:
        issues.append("setgid")
    return issues


@dataclass
class CollectionResult:
    items: list[FileItem]
    gaps: list[str]
    errors: list[str]


class FileCollector:
    """Collects and profiles filesystem items for investigation."""

    def __init__(self, options: ScanOptions | None = None):
        self.options = options or ScanOptions()
        self._suspicious_paths = [
            os.path.expanduser(p) for p in self.options.suspicious_paths
        ]

    # ------------------------------------------------------------------ entry point

    def collect(self, paths: list[str] | None = None) -> list[FileItem]:
        """Collect and profile every item under ``paths``.

        Symlinks to directories are never followed. Each regular file is
        analyzed once (deduplicated by resolved real path).
        """
        targets = list(paths or self.options.paths)
        results: list[FileItem] = []
        seen_real_paths: set[str] = set()

        for target in targets:
            target_path = Path(target)
            if not target_path.exists():
                results.append(
                    FileItem(
                        path=str(target),
                        skipped=True,
                        skip_reason="path does not exist",
                    )
                )
                continue
            self._collect_entry(target_path, results, seen_real_paths)

        # Baseline comparison hook: baseline entries missing from disk are
        # reported as deletions so the caller can account for them.
        baseline = self.options.baseline or {}
        collected_paths = {item.path for item in results if not item.skipped}
        for baseline_path in sorted(baseline):
            expanded = os.path.expanduser(baseline_path)
            if expanded not in collected_paths:
                results.append(
                    FileItem(
                        path=expanded,
                        object_type="file",
                        skipped=True,
                        skip_reason="in baseline but not found on disk",
                        baseline_status="deleted",
                    )
                )

        return results

    # ------------------------------------------------------------------ traversal

    def _collect_entry(
        self,
        path: Path,
        results: list[FileItem],
        seen_real_paths: set[str],
        depth: int = 0,
    ) -> None:
        if depth >= _MAX_TRAVERSAL_DEPTH:
            results.append(
                FileItem(
                    path=str(path), skipped=True, skip_reason="max traversal depth"
                )
            )
            return

        try:
            lst = path.lstat()
        except OSError as exc:
            results.append(
                FileItem(path=str(path), collection_errors=[f"lstat failed: {exc}"])
            )
            return

        mode = lst.st_mode

        # Symlink: record metadata, never follow into a directory.
        if stat.S_ISLNK(mode):
            target: str | None = None
            try:
                target = os.readlink(path)
            except OSError:
                target = None
            results.append(
                FileItem(
                    path=str(path),
                    object_type="symlink",
                    is_symlink=True,
                    symlink_target=target,
                    file_type=FileType.OTHER,
                    hidden=path.name.startswith("."),
                    suspicious_path=self._is_suspicious(str(path)),
                )
            )
            return

        if stat.S_ISDIR(mode):
            if path.name.endswith(".app"):
                bundle = _inspect_bundle(path)
                results.append(
                    FileItem(
                        path=str(path),
                        size=lst.st_size,
                        object_type="bundle",
                        is_bundle=bundle.get("is_bundle", False),
                        bundle_identifier=bundle.get("bundle_identifier"),
                        bundle_executable=bundle.get("bundle_executable"),
                        bundle_issues=list(bundle.get("bundle_issues", [])),
                        file_type=FileType.BUNDLE,
                        hidden=path.name.startswith("."),
                        suspicious_path=self._is_suspicious(str(path)),
                    )
                )
            try:
                children = sorted(path.iterdir())
            except OSError as exc:
                results.append(
                    FileItem(
                        path=str(path),
                        collection_errors=[f"cannot list directory: {exc}"],
                    )
                )
                return
            for child in children:
                self._collect_entry(child, results, seen_real_paths, depth + 1)
            return

        if not stat.S_ISREG(mode):
            # Skip sockets, fifos, devices, etc.
            return

        # Regular file: deduplicate by real path to avoid re-scanning hard links.
        try:
            real = str(path.resolve(strict=False))
        except OSError:
            real = str(path)
        if real in seen_real_paths:
            return
        seen_real_paths.add(real)

        self._analyze_file(path, results)

    # ------------------------------------------------------------------ single file analysis

    def _analyze_file(self, path: Path, results: list[FileItem]) -> None:
        try:
            st = path.lstat()
        except OSError as exc:
            results.append(
                FileItem(path=str(path), collection_errors=[f"lstat failed: {exc}"])
            )
            return

        size = st.st_size
        item_mode = stat.S_IMODE(st.st_mode)

        # Oversized file: skip reading, record only.
        if size > self.options.max_file_size:
            results.append(
                FileItem(
                    path=str(path),
                    size=size,
                    object_type="file",
                    mode=f"{item_mode:04o}",
                    uid=st.st_uid,
                    gid=st.st_gid,
                    owner=_owner_name(st.st_uid),
                    group=_group_name(st.st_gid),
                    oversized=True,
                    skipped=True,
                    skip_reason=f"file exceeds max size {self.options.max_file_size}",
                    hidden=path.name.startswith("."),
                    suspicious_path=self._is_suspicious(str(path)),
                )
            )
            return

        # Read header only for identification.
        try:
            with path.open("rb") as handle:
                header = handle.read(_MAX_READ_FOR_ID)
        except OSError as exc:
            results.append(
                FileItem(
                    path=str(path),
                    size=size,
                    object_type="file",
                    collection_errors=[f"read failed: {exc}"],
                )
            )
            return

        file_type, macho = identify_file_type(path, header)

        now = datetime.now(UTC)
        created_at = datetime.fromtimestamp(st.st_ctime, tz=UTC)
        modified_at = datetime.fromtimestamp(st.st_mtime, tz=UTC)
        recency_delta = now - created_at

        item = FileItem(
            path=str(path),
            size=size,
            object_type="file",
            file_type=file_type,
            macho=macho,
            is_symlink=False,
            hidden=path.name.startswith("."),
            suspicious_path=self._is_suspicious(str(path)),
            recently_created=recency_delta.total_seconds()
            <= self.options.recency_window_seconds,
            recently_modified=(now - modified_at).total_seconds()
            <= self.options.recency_window_seconds,
            created_at=created_at.isoformat(),
            modified_at=modified_at.isoformat(),
            mode=f"{item_mode:04o}",
            uid=st.st_uid,
            gid=st.st_gid,
            owner=_owner_name(st.st_uid),
            group=_group_name(st.st_gid),
            permission_issues=_permission_issues(item_mode),
            embedded_script=_detect_embedded_script(header),
        )

        # SHA-256 hash (streamed, bounded by max_file_size).
        try:
            item.sha256 = _sha256_file(path)
        except OSError as exc:
            item.collection_errors.append(f"hash failed: {exc}")

        # Baseline comparison hook (needs the hash).
        baseline = self.options.baseline or {}
        if baseline and item.sha256 is not None:
            expanded = os.path.expanduser(str(path))
            if expanded not in baseline:
                item.baseline_status = "new"
            elif baseline[expanded] != item.sha256:
                item.baseline_status = "changed"
            else:
                item.baseline_status = "matched"

        results.append(item)

    # ------------------------------------------------------------------ helpers

    def _is_suspicious(self, path: str) -> bool:
        for base in self._suspicious_paths:
            if path == base or path.startswith(base + "/"):
                return True
        return False

    # ------------------------------------------------------------------ quarantine metadata

    async def inspect_quarantine(self, item: FileItem) -> None:
        """Read quarantine metadata (xattr + mdls) without modifying the file.

        Missing tools or empty attributes leave ``quarantine`` False with the
        reason recorded in ``collection_errors``.
        """
        path = item.path
        if not self.options.enable_quarantine:
            return

        quarantine = await run_command(
            ["/usr/bin/xattr", "-p", "com.apple.quarantine", path],
            timeout=10.0,
            max_output=4096,
        )
        if quarantine.error:
            item.collection_errors.append(f"xattr unavailable: {quarantine.error}")
        elif quarantine.exit_code == 0 and quarantine.stdout.strip():
            item.quarantine = True
            raw = quarantine.stdout.strip()
            item.quarantine_agent = raw.splitlines()[0] if raw else None

        wherefrom = await run_command(
            ["/usr/bin/mdls", "-raw", "-name", "kMDItemWhereFromS", path],
            timeout=10.0,
            max_output=4096,
        )
        if wherefrom.exit_code == 0 and wherefrom.stdout.strip():
            item.quarantine_origin = wherefrom.stdout.strip().splitlines()[0]
