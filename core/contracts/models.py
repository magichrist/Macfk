"""Shared data models for MacSOC modules.

Instances serialize to the document shapes validated by the JSON schemas
under ``schemas/`` (observation.schema.json, finding.schema.json, ...,
module_result.schema.json). Modules never invent their own finding or
observation structure; they import from here.
"""

from typing import Any

from pydantic import BaseModel, Field

from .enums import Confidence, IntegrityStatus, ModuleStatus, Severity


class CollectionGap(BaseModel):
    """A collection gap: a resource the module could not fully inspect."""

    resource: str = Field(..., description="Resource that could not be fully inspected")
    reason: str = Field(..., description="Why collection was incomplete")
    required_permission: str | None = Field(
        None, description="Permission that would close the gap, if any"
    )


class Observation(BaseModel):
    """A collected fact, not necessarily suspicious."""

    observation_id: str
    module_id: str
    source: str
    timestamp: str
    object_type: str
    object_identifier: str
    attributes: dict[str, Any] = Field(default_factory=dict)
    evidence_reference: str | None = None


class Event(BaseModel):
    """Activity observed at a particular time."""

    event_id: str
    timestamp: str
    event_type: str
    process_identity: dict[str, Any]
    user_identity: dict[str, Any] = Field(default_factory=dict)
    object_identity: dict[str, Any] = Field(default_factory=dict)
    event_source: str
    raw_evidence_reference: str | None = None


class Finding(BaseModel):
    """An evidence-backed detection produced by a rule."""

    finding_id: str
    rule_id: str
    module_id: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    status: str = "new"
    first_seen: str
    last_seen: str | None = None
    related_observations: list[str] = Field(default_factory=list)
    evidence_references: list[str] = Field(default_factory=list)
    explanation: str = ""
    recommended_actions: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)


class Evidence(BaseModel):
    """A collected artifact with integrity metadata."""

    evidence_id: str
    source: str
    original_path: str
    collected_path: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size: int = Field(ge=0)
    collected_at: str
    collection_method: str
    tool_version: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    integrity_status: IntegrityStatus = IntegrityStatus.UNVERIFIED


class IOC(BaseModel):
    """A threat indicator; external lookups are opt-in, hash-only by default."""

    ioc_id: str
    indicator_type: str
    indicator_value: str
    source: str
    confidence: Confidence
    first_seen: str
    last_seen: str | None = None
    expiration: str | None = None
    tags: list[str] = Field(default_factory=list)


class ModuleResult(BaseModel):
    """Standard result returned by every module."""

    module_id: str
    module_version: str
    started_at: str
    completed_at: str
    status: ModuleStatus
    observations: list[Observation] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    collection_gaps: list[CollectionGap] = Field(default_factory=list)
    statistics: dict[str, Any] = Field(default_factory=dict)
