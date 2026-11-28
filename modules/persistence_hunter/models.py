"""Internal data models for PersistenceHunter.

These are module-internal models used to carry collector output between the
collector, normalizer, and detection stages. They never replace the shared
contracts in ``core.contracts`` (Observation, Finding, Evidence, ...).
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class PersistenceSource(str, Enum):
    LAUNCHD_PLIST = "launchd_plist"
    CRONTAB = "crontab"
    AT_JOB = "at"
    LOGIN_ITEM = "login_item"
    SHELL_STARTUP = "shell_startup"
    SYSTEM_EXTENSION = "system_extension"
    CONFIGURATION_PROFILE = "configuration_profile"


class CodeSigningInfo(BaseModel):
    """Code-signature metadata for one executable (never malware by itself)."""

    signed: bool = False
    status: str = "unknown"  # unsigned | signed | invalid | ad_hoc | unknown
    signer: str | None = None  # apple | developer_id | ad_hoc | unknown | none
    team_id: str | None = None
    signing_identifier: str | None = None
    authorities: list[str] = Field(default_factory=list)
    notarized: bool = False
    error: str | None = None


class ExecutableMeta(BaseModel):
    """The configured executable referenced by a persistence item."""

    path: str | None = None
    args: list[str] = Field(default_factory=list)
    exists: bool = False
    sha256: str | None = None


class FileMetadata(BaseModel):
    """Owner and permission metadata for a persistence file (lstat, no symlink following)."""

    uid: int | None = None
    gid: int | None = None
    owner: str | None = None
    group: str | None = None
    mode: str | None = None
    octal: str | None = None
    world_writable: bool = False
    owned_by_root: bool = False
    size: int | None = None


class PersistenceFlags(BaseModel):
    """Configured / loaded / running state of one persistence item."""

    configured: bool = True
    loaded: bool = False
    running: bool = False
    enabled: bool = True
    condition: bool = False
    duplicate_label: bool = False


class LaunchdKeys(BaseModel):
    """Relevant launchd keys from a property list."""

    run_at_load: bool = False
    keep_alive: bool = False
    on_demand: bool = False
    limit_load_to_session_type: str | None = None
    start_interval: int | None = None


class LaunchdItem(BaseModel):
    """One enriched launchd persistence item, ready for normalization."""

    domain: str
    source_path: str
    source_type: str = PersistenceSource.LAUNCHD_PLIST
    label: str
    plist: dict[str, Any] = Field(default_factory=dict)
    metadata: FileMetadata = Field(default_factory=FileMetadata)
    persistence: PersistenceFlags = Field(default_factory=PersistenceFlags)
    executable: ExecutableMeta = Field(default_factory=ExecutableMeta)
    code_signing: CodeSigningInfo = Field(default_factory=CodeSigningInfo)
    launchd: LaunchdKeys = Field(default_factory=LaunchdKeys)


class CronEntry(BaseModel):
    """One cron or at job entry."""

    source_path: str
    source_type: str = PersistenceSource.CRONTAB
    content: str = ""
    commands: list[dict[str, Any]] = Field(default_factory=list)
    executable: ExecutableMeta = Field(default_factory=ExecutableMeta)
    persistence: PersistenceFlags = Field(default_factory=PersistenceFlags)


class PersistenceOutcome(BaseModel):
    """Complete read-only collection outcome for one module run."""

    items: list[LaunchdItem] = Field(default_factory=list)
    cron: list[CronEntry] = Field(default_factory=list)
    at_jobs: list[CronEntry] = Field(default_factory=list)
    login_items: list[dict[str, Any]] = Field(default_factory=list)
    shell_startup: list[dict[str, Any]] = Field(default_factory=list)
    system_extensions: list[dict[str, Any]] = Field(default_factory=list)
    profiles: list[dict[str, Any]] = Field(default_factory=list)
    gaps: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
