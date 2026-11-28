"""Pytest configuration and shared fixtures for MacSOC test suites.

Fixtures defined here are available to every test under ``tests/``. All values
are synthetic; nothing depends on the developer's live macOS system.
"""

from __future__ import annotations

from typing import Any

import pytest

from core.contracts import ModuleResult, ModuleStatus
from tests.fixtures import (
    FakeModule,
    FakePermissionContext,
    FakeSubprocessRunner,
    make_collection_gap,
    make_evidence,
    make_finding,
    make_ioc,
    make_manifest,
    make_module_result,
    make_observation,
)


@pytest.fixture
def synthetic_observation() -> Any:
    return make_observation()


@pytest.fixture
def synthetic_finding() -> Any:
    return make_finding()


@pytest.fixture
def synthetic_evidence() -> Any:
    return make_evidence()


@pytest.fixture
def synthetic_collection_gap() -> Any:
    return make_collection_gap()


@pytest.fixture
def synthetic_module_result() -> ModuleResult:
    return make_module_result()


@pytest.fixture
def synthetic_ioc() -> Any:
    return make_ioc()


@pytest.fixture
def synthetic_manifest() -> Any:
    return make_manifest()


@pytest.fixture
def fake_permission_context() -> FakePermissionContext:
    """Permission context with no real permissions granted."""
    return FakePermissionContext({"root": False, "full_disk_access": False})


@pytest.fixture
def fake_subprocess_runner() -> FakeSubprocessRunner:
    return FakeSubprocessRunner()


@pytest.fixture
def fake_module() -> FakeModule:
    return FakeModule()


@pytest.fixture
def partial_module_result() -> ModuleResult:
    return make_module_result(status=ModuleStatus.PARTIAL)
