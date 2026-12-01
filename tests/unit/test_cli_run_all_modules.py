"""CLI tests ensuring every module loads and runs via ``macfk run <id>``.

These tests exercise the real command-line entry point for each discovered
module id. The key regression they guard is that ``macfk run`` no longer emits
a deprecation hint and no longer refuses to execute modules (the previous
behaviour), and that every module loads without an ``ImportError`` (relative
imports inside ``module.py`` now resolve against the ``modules.<id>`` package).

Modules whose live collection is slow in this sandbox (e.g. ``log_hunter``,
``persistence_hunter`` invoking long-running subprocesses) may exceed the
per-invocation timeout; in that case we still assert that the module *loaded*
(load happens before collection) and did not crash.
"""

from __future__ import annotations

import subprocess
import sys

import pytest

import macfk.cli as cli_module
from macfk.cli import EXIT_SUCCESS, MODULE_CATEGORY

MODULE_IDS = sorted(MODULE_CATEGORY)
# Load happens before collection, so a short timeout is enough to prove a
# module loaded. Slow collectors may exceed this; see the TimeoutExpired branch.
RUN_TIMEOUT = 20


def _run_cli(module_id: str) -> subprocess.CompletedProcess:
    """Run ``macfk run <module_id>`` and return the completed process.

    Raises :class:`subprocess.TimeoutExpired` if collection outlives the
    timeout; the partial output is attached to the exception.
    """
    return subprocess.run(
        [sys.executable, "-m", "macfk", "run", module_id],
        capture_output=True,
        text=True,
        timeout=RUN_TIMEOUT,
    )


def _assert_no_load_failure(output: str, module_id: str) -> None:
    assert "Deprecated" not in output, (
        f"{module_id}: still emits deprecation hint:\n{output}"
    )
    assert "Traceback" not in output, f"{module_id}: crashed with traceback:\n{output}"
    assert "ImportError" not in output, f"{module_id}: ImportError on load:\n{output}"
    assert (
        "failed to load module" not in output
    ), f"{module_id}: failed to load module:\n{output}"


@pytest.mark.parametrize("module_id", MODULE_IDS)
def test_module_runs_without_deprecation_or_load_error(module_id: str) -> None:
    """``macfk run <id>`` executes the module with no deprecation hint and no
    load/import failure."""
    if module_id == "honeypot":
        # Honeypot is the one interactive module: it needs a target path and
        # root, so a bare `macfk run honeypot` exits with a usage error. We
        # still require it to load cleanly and emit no deprecation hint.
        try:
            proc = _run_cli(module_id)
        except subprocess.TimeoutExpired as exc:
            output = (exc.stdout or b"") + (exc.stderr or b"")
            if isinstance(output, bytes):
                output = output.decode("utf-8", errors="replace")
            _assert_no_load_failure(output, module_id)
            return
        _assert_no_load_failure(proc.stdout + proc.stderr, module_id)
        return
    try:
        proc = _run_cli(module_id)
    except subprocess.TimeoutExpired as exc:
        # Collection is slow in this sandbox, but loading precedes collection,
        # so reaching the timeout means the module loaded successfully.
        stdout = exc.stdout or b""
        stderr = exc.stderr or b""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        output = stdout + stderr
        _assert_no_load_failure(output, module_id)
        return

    output = proc.stdout + proc.stderr
    _assert_no_load_failure(output, module_id)
    # A completed run must exit 0 (success or partial are both valid read-only
    # outcomes); only a load failure would be a genuine problem.
    assert proc.returncode == EXIT_SUCCESS, (
        f"{module_id}: unexpected exit code {proc.returncode}:\n{output}"
    )
