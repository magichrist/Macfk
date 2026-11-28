"""Domain models for SystemProfiler.

Findings, observations, evidence and collection gaps use the shared contracts
from ``core.contracts``; this file only holds raw collection domain objects.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from core.contracts import CollectionGap


class ArchitectureInfo(BaseModel):
    machine_arch: str | None = None  # arm64 / x86_64 / other
    rosetta_active: bool | None = None


class HardwareInfo(BaseModel):
    chip: str | None = None
    physical_cpus: int | None = None
    logical_cpus: int | None = None
    memory_bytes: int | None = None


class OsInfo(BaseModel):
    product_name: str | None = None
    product_version: str | None = None
    build_version: str | None = None
    kernel_release: str | None = None


class StorageInfo(BaseModel):
    device: str | None = None
    total_bytes: int | None = None
    available_bytes: int | None = None


class DisplayInfo(BaseModel):
    name: str | None = None
    display_type: str | None = None
    resolution: str | None = None
    chipset_model: str | None = None


class ApplicationInfo(BaseModel):
    bundle_id: str | None = None
    name: str | None = None
    version: str | None = None
    path: str | None = None


class ServiceInfo(BaseModel):
    label: str | None = None
    pid: int | None = None
    status: str | None = None


class ExtensionInfo(BaseModel):
    bundle_id: str | None = None
    version: str | None = None
    team_id: str | None = None
    state: str | None = None
    type: str | None = None  # "system_extension" | "kernel_extension"


class UserGroupInfo(BaseModel):
    users: list[str] = Field(default_factory=list)
    groups: list[str] = Field(default_factory=list)
    administrators: list[str] = Field(default_factory=list)


class PostureCheck(BaseModel):
    check: str
    enabled: bool | None = None
    status: str = "unknown"
    source: str = ""
    detail: str = ""
    exit_code: int | None = None
    timed_out: bool = False
    error: str | None = None


class SystemProfileOutcome(BaseModel):
    """Result of collecting the full system profile."""

    architecture: ArchitectureInfo = Field(default_factory=ArchitectureInfo)
    hardware: HardwareInfo = Field(default_factory=HardwareInfo)
    os: OsInfo = Field(default_factory=OsInfo)
    storage: StorageInfo = Field(default_factory=StorageInfo)
    displays: list[DisplayInfo] = Field(default_factory=list)
    applications: list[ApplicationInfo] = Field(default_factory=list)
    packages: list[str] = Field(default_factory=list)
    users_groups: UserGroupInfo = Field(default_factory=UserGroupInfo)
    services: list[ServiceInfo] = Field(default_factory=list)
    system_extensions: list[ExtensionInfo] = Field(default_factory=list)
    kernel_extensions: list[ExtensionInfo] = Field(default_factory=list)
    mdm: dict[str, Any] | None = None
    configuration_profiles: int | None = None
    posture_checks: list[PostureCheck] = Field(default_factory=list)
    security_software: list[ApplicationInfo] = Field(default_factory=list)
    gaps: list[CollectionGap] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
