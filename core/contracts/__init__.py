"""Frozen shared module contract for MacSOC.

Every investigation module implements :class:`SecurityModule` and returns a
:class:`ModuleResult`. Findings, observations, events, evidence, and IOCs use
the shared models below, all of which are validated against the JSON schemas
under ``schemas/``.

Owned exclusively by agent-00 (Technical Architect / Integration Lead).
Read-only for every other agent. Changes require an ADR under ``docs/adr/``.
"""

from .enums import (
    Confidence,
    IntegrityStatus,
    ModuleStatus,
    Severity,
)
from .manifest_loader import ModuleManifest, load_manifest
from .models import (
    IOC,
    CollectionGap,
    Evidence,
    Finding,
    ModuleResult,
    Observation,
)
from .protocol import SecurityModule

__all__ = [
    "IOC",
    "CollectionGap",
    "Confidence",
    "Event",
    "Evidence",
    "Finding",
    "IntegrityStatus",
    "ModuleManifest",
    "ModuleResult",
    "ModuleStatus",
    "Observation",
    "SecurityModule",
    "Severity",
    "load_manifest",
]
