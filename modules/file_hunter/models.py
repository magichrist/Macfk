"""Internal data models for FileHunter.

These are module-internal models used to carry collector output between the
collector, normalizer, and detection stages. They never replace the shared
contracts in ``core.contracts`` (Observation, Finding, Evidence, ...).
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class FileType(str, Enum):
    MACHO_32 = "macho_32"
    MACHO_64 = "macho_64"
    UNIVERSAL = "universal"
    SCRIPT = "script"
    BUNDLE = "bundle"
    OTHER = "other"


class FileItem(BaseModel):
    """One collected filesystem item.

    All fields are read-only snapshot data: permissions, ownership, hashes,
    and type identification. Nothing here authorizes any modification.
    """

    path: str
    object_type: str = "file"
    size: int = 0
    sha256: str | None = None
    file_type: FileType = FileType.OTHER
    macho: dict[str, Any] | None = None
    is_symlink: bool = False
    symlink_target: str | None = None
    hidden: bool = False
    suspicious_path: bool = False
    recently_created: bool = False
    recently_modified: bool = False
    created_at: str | None = None
    modified_at: str | None = None
    mode: str | None = None
    uid: int | None = None
    gid: int | None = None
    owner: str | None = None
    group: str | None = None
    permission_issues: list[str] = Field(default_factory=list)
    is_bundle: bool = False
    bundle_identifier: str | None = None
    bundle_executable: str | None = None
    bundle_issues: list[str] = Field(default_factory=list)
    embedded_script: bool = False
    quarantine: bool = False
    quarantine_agent: str | None = None
    quarantine_origin: str | None = None
    oversized: bool = False
    skipped: bool = False
    skip_reason: str | None = None
    collection_errors: list[str] = Field(default_factory=list)
    baseline_status: str | None = None  # matched | new | changed | deleted


class ScanOptions(BaseModel):
    """User-configurable scan options for FileHunter."""

    paths: list[str] = Field(default_factory=list)
    max_file_size: int = 50 * 1024 * 1024  # 50 MiB
    recency_window_seconds: int = 24 * 60 * 60  # 24 h
    suspicious_paths: list[str] = Field(
        default_factory=lambda: [
            "/tmp",
            "/var/folders",
            "/private/var/folders",
            "~/Library/LaunchAgents",
            "~/Library/LaunchDaemons",
            "/Library/LaunchAgents",
            "/Library/LaunchDaemons",
        ]
    )
    enable_quarantine: bool = True  # xattr quarantine metadata (read-only)
    baseline: dict[str, str] | None = None  # path -> sha256 snapshot for comparison
