"""Tests for the scoped test/lint shell scripts (agent-00 owned, T-00-06).

These scripts must accept an explicit path and must never default to running
the whole repository while other agents' code is incomplete.
"""

import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS = REPO_ROOT / "scripts"
TEST_SH = SCRIPTS / "test.sh"
LINT_SH = SCRIPTS / "lint.sh"


def run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, check=False)


def test_test_sh_requires_explicit_path() -> None:
    proc = run(["bash", str(TEST_SH)])
    assert proc.returncode == 2
    assert "requires an explicit test path" in proc.stderr


def test_test_sh_refuses_repository_root() -> None:
    proc = run(["bash", str(TEST_SH), "."])
    assert proc.returncode == 2
    assert "not allowed" in proc.stderr


def test_test_sh_rejects_nonexistent_path() -> None:
    proc = run(["bash", str(TEST_SH), "does_not_exist"])
    assert proc.returncode == 1
    assert "does not exist" in proc.stderr


def test_test_sh_runs_pytest_on_explicit_path() -> None:
    proc = run(["bash", str(TEST_SH), "core/contracts/tests/test_enums.py"])
    assert proc.returncode == 0
    assert "passed" in proc.stdout


def test_lint_sh_runs_cleanly() -> None:
    proc = run(["bash", str(LINT_SH)])
    assert proc.returncode == 0
    combined = proc.stdout + proc.stderr
    assert "shellcheck" in combined or "bash syntax OK" in combined
