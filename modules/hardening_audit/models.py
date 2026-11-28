"""Domain models for HardeningAudit."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from core.contracts import CollectionGap


class CheckResult(BaseModel):
    """Result of one hardening check."""

    check: str
    enabled: bool | None = None
    status: str = "unknown"
    source: str = ""
    detail: str = ""
    exit_code: int | None = None
    timed_out: bool = False
    error: str | None = None


class HardeningOutcome(BaseModel):
    """Result of collecting hardening check data."""

    checks: list[CheckResult] = Field(default_factory=list)
    mdm: dict[str, Any] | None = None
    configuration_profiles: int | None = None
    gaps: list[CollectionGap] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
