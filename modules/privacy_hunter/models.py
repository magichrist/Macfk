"""Domain models for PrivacyHunter.

Only domain objects are defined here. Findings, observations, evidence and
collection gaps use the shared contracts from ``core.contracts``.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from core.contracts import CollectionGap


class TCCEntry(BaseModel):
    """One row from the TCC access database."""

    purpose: str
    bundle_id: str | None = None
    client_type: str | None = None
    granted: bool = False
    auth_value: int | None = None
    last_modified: str | None = None
    policy_id: str | None = None


class AppIdentity(BaseModel):
    """Code-signing identity of an application bundle."""

    bundle_id: str | None = None
    path: str | None = None
    signed: bool = False
    ad_hoc: bool = False
    team_id: str | None = None
    signing_identifier: str | None = None
    authorities: list[str] = Field(default_factory=list)
    is_apple: bool = False


class CollectionOutcome(BaseModel):
    """Result of collecting TCC data and application identities."""

    entries: list[TCCEntry] = Field(default_factory=list)
    apps: dict[str, AppIdentity] = Field(default_factory=dict)
    db_path: str | None = None
    gaps: list[CollectionGap] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
