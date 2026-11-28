"""Tests for FileHunter file collection (T-05-06).

Covers stat metadata, hashing, recency windows, hidden executables, suspicious
paths, permissions/ownership, symlink safety, Mach-O identification, scripts,
bundle integrity, quarantine attributes, baseline comparison, and malformed
input. Synthetic fixtures only — nothing depends on the developer's Mac.
"""

from __future__ import annotations

import grp
import os
import pwd
import time
from pathlib import Path

from modules.file_hunter.collector import FileCollector, identify_file_type
from modules.file_hunter.models import FileType, ScanOptions

from .conftest import (
    _result,
    collect,
    inspect_quarantine,
    make_symlink,
    patch_run_command,
    sha256_of,
    write_bundle,
    write_bundle_missing_executable,
    write_java_class,
    write_macho_32,
    write_macho_64,
    write_script,
    write_universal_binary,
)


def _item(items: list, path: str):
    return next(i for i in items if i.path == path)


# ------------------------------------------------------------------ hashing & stat metadata


def test_sha256_and_size(tmp_path: Path) -> None:
    file_path = tmp_path / "sample.bin"
    file_path.write_bytes(b"0123456789" * 1000)
    items = collect(FileCollector(), str(file_path))
    assert len(items) == 1
    item = items[0]
    assert item.sha256 == sha256_of(file_path)
    assert item.size == len(file_path.read_bytes())


def test_mode_owner_and_permission_issues(tmp_path: Path) -> None:
    file_path = tmp_path / "tool.bin"
    file_path.write_bytes(b"x")
    file_path.chmod(0o4755)  # owner executable + setuid
    items = collect(FileCollector(), str(file_path))
    item = _item(items, str(file_path))
    assert item.mode == "4755"
    assert item.uid == os.getuid()
    assert item.owner == pwd.getpwuid(os.getuid()).pw_name
    assert item.group == grp.getgrgid(os.getgid()).gr_name
    assert "setuid" in item.permission_issues


def test_world_writable_flagged(tmp_path: Path) -> None:
    file_path = tmp_path / "writable.bin"
    file_path.write_bytes(b"x")
    file_path.chmod(0o666)
    items = collect(FileCollector(), str(file_path))
    item = _item(items, str(file_path))
    assert "world_writable" in item.permission_issues


# ------------------------------------------------------------------ recency


def test_recently_created_file(tmp_path: Path) -> None:
    file_path = tmp_path / "fresh.bin"
    file_path.write_bytes(b"fresh")
    items = collect(FileCollector(), str(file_path))
    item = _item(items, str(file_path))
    assert item.recently_created is True
    assert item.created_at is not None


def test_recently_modified_reflects_mtime(tmp_path: Path) -> None:
    file_path = tmp_path / "aged.bin"
    file_path.write_bytes(b"aged")
    old = time.time() - 2 * 365 * 86400  # two years ago
    os.utime(file_path, (old, old))
    items = collect(FileCollector(), str(file_path))
    item = _item(items, str(file_path))
    assert item.recently_modified is False
    assert item.modified_at is not None


# ------------------------------------------------------------------ hidden executables & suspicious paths


def test_hidden_executable(tmp_path: Path) -> None:
    hidden = tmp_path / ".hidden_tool"
    hidden.write_bytes(b"#!/bin/sh\nexit 0\n")
    hidden.chmod(0o755)
    items = collect(FileCollector(), str(hidden))
    item = _item(items, str(hidden))
    assert item.hidden is True
    assert item.embedded_script is True


def test_executable_in_suspicious_path(tmp_path: Path) -> None:
    file_path = tmp_path / "dropped.bin"
    file_path.write_bytes(b"x")
    options = ScanOptions(suspicious_paths=[str(tmp_path)])
    items = collect(FileCollector(options=options), str(file_path))
    item = _item(items, str(file_path))
    assert item.suspicious_path is True


def test_executable_outside_suspicious_paths_not_flagged(tmp_path: Path) -> None:
    file_path = tmp_path / "dropped.bin"
    file_path.write_bytes(b"x")
    # With no suspicious paths configured, nothing is flagged.
    options = ScanOptions(suspicious_paths=[])
    items = collect(FileCollector(options=options), str(file_path))
    item = _item(items, str(file_path))
    assert item.suspicious_path is False


# ------------------------------------------------------------------ symlink safety


def test_symlink_not_followed(tmp_path: Path) -> None:
    target = tmp_path / "real_file.txt"
    target.write_bytes(b"real content")
    link = make_symlink(tmp_path, "real_file.txt")
    items = collect(FileCollector(), str(link))
    assert len(items) == 1
    item = items[0]
    assert item.is_symlink is True
    assert item.symlink_target == "real_file.txt"
    assert item.object_type == "symlink"
    assert item.sha256 is None  # target was not hashed


def test_symlink_to_directory_not_traversed(tmp_path: Path) -> None:
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (real_dir / "nested.bin").write_bytes(b"nested")
    link = make_symlink(tmp_path, "real_dir")
    items = collect(FileCollector(), str(link))
    assert len(items) == 1
    assert items[0].is_symlink is True


# ------------------------------------------------------------------ oversized & missing


def test_oversized_file_skipped_without_reading(tmp_path: Path) -> None:
    file_path = tmp_path / "big.bin"
    file_path.write_bytes(b"x" * (60 * 1024 * 1024))  # 60 MiB > 50 MiB default
    items = collect(FileCollector(), str(file_path), max_file_size=50 * 1024 * 1024)
    assert len(items) == 1
    assert items[0].skipped is True
    assert items[0].oversized is True
    assert items[0].sha256 is None
    assert "exceeds max size" in (items[0].skip_reason or "")


def test_missing_path_recorded_without_crash(tmp_path: Path) -> None:
    items = collect(FileCollector(), "/tmp/definitely_does_not_exist_macsoc_12345")
    assert len(items) == 1
    assert items[0].skipped is True
    assert items[0].sha256 is None


# ------------------------------------------------------------------ Mach-O & scripts & bundles


def test_macho_64_identified(tmp_path: Path) -> None:
    file_path = write_macho_64(tmp_path / "app64")
    file_type, macho = identify_file_type(file_path, file_path.read_bytes())
    assert file_type == FileType.MACHO_64
    assert macho["cpu_type"] == "x86"


def test_macho_32_identified(tmp_path: Path) -> None:
    file_path = write_macho_32(tmp_path / "app32")
    file_type, _ = identify_file_type(file_path, file_path.read_bytes())
    assert file_type == FileType.MACHO_32


def test_universal_binary_identified(tmp_path: Path) -> None:
    file_path = write_universal_binary(tmp_path / "universal")
    file_type, macho = identify_file_type(file_path, file_path.read_bytes())
    assert file_type == FileType.UNIVERSAL
    assert macho["is_universal"] is True
    assert "arm64" in macho["architectures"]


def test_java_class_not_mistaken_for_universal(tmp_path: Path) -> None:
    file_path = write_java_class(tmp_path / "Hello.class")
    file_type, _ = identify_file_type(file_path, file_path.read_bytes())
    assert file_type == FileType.OTHER


def test_script_detected(tmp_path: Path) -> None:
    file_path = write_script(tmp_path / "run.sh")
    file_type, _ = identify_file_type(file_path, file_path.read_bytes())
    # Shebang files are not Mach-O; the collector still marks embedded_script.
    assert file_type == FileType.OTHER
    items = collect(FileCollector(), str(file_path))
    assert _item(items, str(file_path)).embedded_script is True


def test_app_bundle_inspected(tmp_path: Path) -> None:
    app_dir = write_bundle(tmp_path / "MyApp.app")
    items = collect(FileCollector(), str(app_dir))
    bundle = _item(items, str(app_dir))
    assert bundle.object_type == "bundle"
    assert bundle.is_bundle is True
    assert bundle.bundle_identifier == "com.example.myapp"
    assert bundle.bundle_executable == "MyApp"


def test_bundle_integrity_missing_executable(tmp_path: Path) -> None:
    app_dir = write_bundle_missing_executable(tmp_path / "Broken.app")
    items = collect(FileCollector(), str(app_dir))
    bundle = _item(items, str(app_dir))
    assert bundle.is_bundle is True
    assert bundle.bundle_issues
    assert any("not found" in issue for issue in bundle.bundle_issues)


# ------------------------------------------------------------------ quarantine metadata


def test_quarantine_metadata_collected(monkeypatch, tmp_path) -> None:
    file_path = tmp_path / "downloaded.bin"
    file_path.write_bytes(b"x")
    item = FileCollector().collect([str(file_path)])[0]
    patch_run_command(
        monkeypatch,
        [
            (
                lambda exe: exe.endswith("xattr"),
                _result(
                    exit_code=0,
                    stdout="00000000-0000-0000-0000-000000000000\nChrome.app\n",
                ),
            ),
            (
                lambda exe: exe.endswith("mdls"),
                _result(exit_code=0, stdout="https://example.com/download.dmg"),
            ),
        ],
    )
    inspect_quarantine(FileCollector(), item)
    assert item.quarantine is True
    assert item.quarantine_agent == "00000000-0000-0000-0000-000000000000"
    assert item.quarantine_origin == "https://example.com/download.dmg"


def test_quarantine_missing_tools_graceful(monkeypatch, tmp_path) -> None:
    file_path = tmp_path / "downloaded.bin"
    file_path.write_bytes(b"x")
    item = FileCollector().collect([str(file_path)])[0]
    patch_run_command(
        monkeypatch,
        [(lambda exe: True, _result(error="executable not found in PATH: xattr"))],
    )
    inspect_quarantine(FileCollector(), item)
    assert item.quarantine is False
    assert item.collection_errors


# ------------------------------------------------------------------ collection errors


def test_hash_failure_captured_as_error(tmp_path: Path, monkeypatch) -> None:
    file_path = tmp_path / "unreadable.bin"
    file_path.write_bytes(b"secret")

    def failing_hash(path):
        raise OSError("simulated hash failure")

    monkeypatch.setattr("modules.file_hunter.collector._sha256_file", failing_hash)
    items = collect(FileCollector(), str(file_path))
    assert len(items) == 1
    assert items[0].sha256 is None
    assert items[0].collection_errors
    assert "hash failed" in items[0].collection_errors[0]


# ------------------------------------------------------------------ dedupe & baseline


def test_collect_dedupes_by_real_path(tmp_path: Path) -> None:
    file_path = tmp_path / "dedup.bin"
    file_path.write_bytes(b"deduplicate-me")
    link = make_symlink(tmp_path, "dedup.bin")
    items = collect(FileCollector(), str(file_path), str(link))
    assert len(items) == 2
    hashed = [i for i in items if i.sha256 is not None]
    assert len(hashed) == 1


def test_baseline_matched_changed_new_deleted(tmp_path: Path) -> None:
    unchanged = tmp_path / "unchanged.bin"
    unchanged.write_bytes(b"same")
    changed = tmp_path / "changed.bin"
    changed.write_bytes(b"v2")
    new_file = tmp_path / "new.bin"
    new_file.write_bytes(b"brand new")

    baseline = {
        str(unchanged): sha256_of(unchanged),
        str(changed): "0" * 64,  # stale hash -> changed
        str(tmp_path / "deleted.bin"): "0" * 64,  # missing from disk -> deleted
    }
    items = collect(
        FileCollector(options=ScanOptions(baseline=baseline)),
        str(unchanged),
        str(changed),
        str(new_file),
    )

    by_path = {i.path: i for i in items}
    assert by_path[str(unchanged)].baseline_status == "matched"
    assert by_path[str(changed)].baseline_status == "changed"
    assert by_path[str(new_file)].baseline_status == "new"
    deleted = [i for i in items if i.baseline_status == "deleted"]
    assert len(deleted) == 1
    assert deleted[0].skipped is True
    assert "not found on disk" in (deleted[0].skip_reason or "")
