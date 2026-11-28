"""Make the MacSOC root and the agent-owned Python adapters importable from
this test directory. Tests import the read-only shared contract
(core.contracts.models.Event) and the event consumer adapter without
installing the Python package."""

import os
import sys
import tempfile
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent  # .../native/endpoint_security/tests
PYTHON_ADAPTER_DIR = TESTS_DIR.parent / "Python"  # .../native/endpoint_security/Python
REPO_ROOT = TESTS_DIR.parents[3]  # MacSOC repo root

for path in (str(REPO_ROOT), str(PYTHON_ADAPTER_DIR)):
    if path not in sys.path:
        sys.path.insert(0, path)


@pytest.fixture
def consumer_path():
    """Short AF_UNIX socket path (macOS limits sun_path to ~108 chars)."""
    fd, path = tempfile.mkstemp(dir="/tmp", prefix="mcs_es_")
    os.close(fd)
    os.unlink(path)
    yield path
    try:
        os.unlink(path)
    except OSError:
        pass
