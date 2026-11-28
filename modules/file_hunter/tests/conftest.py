"""Shared synthetic fixtures for FileHunter tests.

Nothing depends on the developer's live Mac. Mach-O / universal-binary
headers are fabricated in-memory with just enough structure to exercise the
collector's identification logic.
"""

from __future__ import annotations

import asyncio
import os
import struct
from pathlib import Path

import pytest

import modules.file_hunter.collector as collector_mod
from core.execution.subprocess_runner import SubprocessResult
from modules.file_hunter.collector import FileCollector
from modules.file_hunter.models import ScanOptions

# Mach-O magic constants as they appear in file bytes (big-endian read).
MH_MAGIC = 0xFEEDFACE  # 32-bit Mach-O
MH_MAGIC_64 = 0xFEEDFACF  # 64-bit Mach-O
FAT_MAGIC = 0xCAFEBABE  # universal binary, big-endian
FAT_CIGAM = 0xCBFAEDFE  # universal binary, little-endian


def write_macho_64(path: Path) -> Path:
    """A minimal (header-only) 64-bit big-endian Mach-O."""
    header = struct.pack(
        ">IIIIIIII",
        MH_MAGIC_64,  # magic
        7,  # cputype x86
        0,  # cpusubtype
        2,  # filetype MH_EXECUTE
        0,  # ncmds
        0,  # sizeofcmds
        0,  # flags
        0,  # reserved
    )
    path.write_bytes(header)
    return path


def write_macho_32(path: Path) -> Path:
    """A minimal (header-only) 32-bit big-endian Mach-O."""
    header = struct.pack(
        ">IIIIIII",
        MH_MAGIC,  # magic
        12,  # cputype arm
        0,  # cpusubtype
        2,  # filetype
        0,  # ncmds
        0,  # sizeofcmds
        0,  # flags
    )
    path.write_bytes(header)
    return path


def write_macho_64_little(path: Path) -> Path:
    """A 64-bit Mach-O with little-endian fields (magic bytes identical to BE)."""
    header = b"\xfe\xed\xfa\xcf"  # MH_MAGIC_64 bytes
    header += struct.pack("<IIIIII", 0x01000000, 0, 2, 0, 0, 0)  # LE fields
    path.write_bytes(header)
    return path


def write_universal_binary(path: Path, arches: list[int] | None = None) -> Path:
    """A universal (fat) binary with two architecture slices."""
    arches = arches or [7, 0x01000000]  # x86 + arm64
    nfat = len(arches)
    body = b""
    for cpu in arches:
        body += struct.pack(
            ">IIIII",
            cpu,  # cputype
            0,  # cpusubtype
            4096,  # offset
            4096,  # size
            12,  # align
        )
    header = struct.pack(">II", FAT_MAGIC, nfat) + body
    path.write_bytes(header)
    return path


def write_java_class(path: Path) -> Path:
    """A Java class file: starts with 0xCAFEBABE but is NOT a universal binary."""
    path.write_bytes(struct.pack(">II", FAT_MAGIC, 0x00000034))  # minor/major version
    return path


def write_script(path: Path) -> Path:
    """A shell script with a shebang."""
    path.write_bytes(b"#!/bin/bash\necho hello\n")
    path.chmod(0o755)
    return path


def write_plain_text(path: Path) -> Path:
    path.write_bytes(b"this is just a text file\n")
    return path


def write_bundle(path: Path) -> Path:
    """A minimal .app bundle with an Info.plist and its executable."""
    app = path
    (app / "Contents" / "MacOS").mkdir(parents=True, exist_ok=True)
    (app / "Contents" / "MacOS" / "MyApp").write_bytes(b"executable")
    plist = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        b'<plist version="1.0">\n'
        b"<dict>\n"
        b"  <key>CFBundleIdentifier</key><string>com.example.myapp</string>\n"
        b"  <key>CFBundleExecutable</key><string>MyApp</string>\n"
        b"  <key>CFBundleName</key><string>MyApp</string>\n"
        b"  <key>CFBundleShortVersionString</key><string>1.0</string>\n"
        b"</dict>\n"
        b"</plist>\n"
    )
    (app / "Contents" / "Info.plist").write_bytes(plist)
    return app


def write_bundle_missing_executable(path: Path) -> Path:
    """A .app bundle whose declared executable is absent (integrity issue)."""
    app = path
    (app / "Contents").mkdir(parents=True, exist_ok=True)
    plist = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<plist version="1.0">\n'
        b"<dict>\n"
        b"  <key>CFBundleIdentifier</key><string>com.example.broken</string>\n"
        b"  <key>CFBundleExecutable</key><string>MissingApp</string>\n"
        b"</dict>\n"
        b"</plist>\n"
    )
    (app / "Contents" / "Info.plist").write_bytes(plist)
    return app


def make_symlink(tmp_path: Path, target: str) -> Path:
    link = tmp_path / "link_to_target"
    os.symlink(target, link)
    return link


def sha256_of(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _result(exit_code=0, stdout="", stderr="", error=None):
    return SubprocessResult(
        command=["/usr/bin/xattr"],
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        timed_out=False,
        output_truncated=False,
        duration_seconds=0.0,
        error=error,
    )


def patch_run_command(monkeypatch, responses):
    """Replace ``run_command`` with an awaitable dispatch on the command's first
    argument (``inspect_quarantine`` awaits the runner)."""

    async def fake(command, **kwargs):
        exe = command[0] if command else ""
        for predicate, result in responses:
            if predicate(exe):
                return result
        return _result(exit_code=1, stderr="no mock for " + str(exe))

    monkeypatch.setattr(collector_mod, "run_command", fake)


@pytest.fixture
def collector() -> FileCollector:
    return FileCollector(options=ScanOptions(max_file_size=50 * 1024 * 1024))


def collect(collector: FileCollector, *paths: str, **options) -> list:
    if options:
        collector = FileCollector(options=ScanOptions(**options))
    return collector.collect(list(paths))


def inspect_quarantine(collector: FileCollector, item) -> None:
    asyncio.run(collector.inspect_quarantine(item))
