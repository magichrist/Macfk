"""Pytest fixtures for the workbench UI test suite.

All core APIs are mocked with :class:`FakeCoreAPI`; no live system, filesystem,
or module collector is touched.
"""

from __future__ import annotations

import pytest

from apps.workbench.api.protocol import CoreAPI
from apps.workbench.app import MacSOCApp
from apps.workbench.state.app_state import AppState
from apps.workbench.tests.fakes import FakeCoreAPI


@pytest.fixture
def fake_core() -> CoreAPI:
    return FakeCoreAPI()


@pytest.fixture
def state(fake_core: CoreAPI) -> AppState:
    return AppState(core=fake_core)


@pytest.fixture
def app(state: AppState) -> MacSOCApp:
    return MacSOCApp(state=state)


__all__ = ["app", "fake_core", "state"]
