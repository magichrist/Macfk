"""Internal data models for ProcHunter.

These are module-internal models used to carry collector output between the
collector, normalizer, and detection stages. They never replace the shared
contracts in ``core.contracts`` (Observation, Finding, Evidence, ...).
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ExecutableMeta(BaseModel):
    """Executable metadata for a process."""

    path: str | None = None
    args: list[str] = Field(default_factory=list)
    exists: bool = False
    sha256: str | None = None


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


class ProcessMeta(BaseModel):
    """One enumerated process."""

    pid: int
    ppid: int | None = None
    uid: int | None = None
    gid: int | None = None
    user: str | None = None
    group: str | None = None
    name: str | None = None  # comm
    path: str | None = None  # executable path (first argument or comm)
    args: list[str] = Field(default_factory=list)
    start_time: str | None = None  # UTC ISO-8601
    cpu_percent: float | None = None
    mem_bytes: int | None = None


class ProcessOutcome(BaseModel):
    """Complete read-only collection outcome for one module run."""

    processes: list[ProcessMeta] = Field(default_factory=list)
    executables: dict[str, ExecutableMeta] = Field(default_factory=dict)
    code_signing: dict[str, CodeSigningInfo] = Field(default_factory=dict)
    gaps: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
