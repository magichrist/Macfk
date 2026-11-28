"""Domain models for ExtensionHunter.

Findings, observations, evidence and collection gaps use the shared contracts
from ``core.contracts``; this file only holds raw collection domain objects.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from core.contracts import CollectionGap


class ExtensionInfo(BaseModel):
    """One installed extension (system, kernel, driver, network...)."""

    bundle_id: str | None = None
    version: str | None = None
    team_id: str | None = None
    state: str | None = None
    type: str | None = (
        None  # system_extension | kernel_extension | driver_extension | network_extension
    )
    executable_path: str | None = None
    signed: bool | None = None
    ad_hoc: bool = False
    authorities: list[str] = Field(default_factory=list)
    is_apple: bool = False
    detail: str = ""


class ExtensionOutcome(BaseModel):
    """Result of collecting extension inventory."""

    system_extensions: list[ExtensionInfo] = Field(default_factory=list)
    kernel_extensions: list[ExtensionInfo] = Field(default_factory=list)
    gaps: list[CollectionGap] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
