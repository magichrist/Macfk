"""Synthetic test fixtures shared across MacSOC module test suites.

Every builder here produces in-memory, schema-conformant objects using only
synthetic values. Nothing reads the live macOS system, spawns a real process,
or requires real permissions. Fixtures are reusable by module agents within
their own owned test directories and by agent-10's cross-cutting suites.
"""

from .manifests import make_manifest
from .models import (
    make_collection_gap,
    make_evidence,
    make_finding,
    make_ioc,
    make_module_result,
    make_observation,
)
from .modules import FakeModule, make_module
from .permissions import FakePermissionContext
from .subprocess import FakeSubprocessRunner

__all__ = [
    "FakeModule",
    "FakePermissionContext",
    "FakeSubprocessRunner",
    "make_collection_gap",
    "make_evidence",
    "make_finding",
    "make_ioc",
    "make_manifest",
    "make_module",
    "make_module_result",
    "make_observation",
]
