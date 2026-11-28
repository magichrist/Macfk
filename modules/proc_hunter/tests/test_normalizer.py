"""Tests for ProcHunter normalization. Synthetic fixtures only."""

from __future__ import annotations

import hashlib
from pathlib import Path

from proc_hunter.models import (
    CodeSigningInfo,
    ExecutableMeta,
    ProcessMeta,
    ProcessOutcome,
)
from proc_hunter.normalizer import MODULE_ID, normalize_outcome

from core.contracts import Observation


def _process(**overrides):
    data = {
        "pid": 4321,
        "ppid": 1,
        "uid": 501,
        "gid": 20,
        "user": "alice",
        "group": "staff",
        "name": "evil",
        "path": "/tmp/evil.app/Contents/MacOS/evil",
        "args": ["--beacon"],
        "start_time": "2026-01-01T00:10:00+00:00",
        "cpu_percent": 12.5,
        "mem_bytes": 41943040,
    }
    data.update(overrides)
    return ProcessMeta(**data)


def _outcome(*processes, executables=None, code_signing=None):
    return ProcessOutcome(
        processes=list(processes),
        executables=executables or {},
        code_signing=code_signing or {},
    )


def test_normalize_outcome_returns_observations():
    observations, _evidence = normalize_outcome(
        _outcome(_process()), MODULE_ID, "1.0.0"
    )
    assert len(observations) == 1
    obs = observations[0]
    assert isinstance(obs, Observation)
    assert obs.module_id == MODULE_ID
    assert obs.source == "ps"
    assert obs.object_type == "process"
    assert obs.object_identifier == "4321"
    assert obs.evidence_reference == "proc_hunter:process:4321"
    assert obs.timestamp


def test_normalize_process_attributes():
    parent = _process(
        pid=1, ppid=0, uid=0, user="root", name="launchd", path="/sbin/launchd"
    )
    child = _process(
        pid=4321, ppid=1, path="/tmp/evil.app/Contents/MacOS/evil", args=["--beacon"]
    )
    signing = CodeSigningInfo(signed=False, status="unsigned", signer="none")
    executable = ExecutableMeta(
        path="/tmp/evil.app/Contents/MacOS/evil",
        args=["--beacon"],
        exists=True,
        sha256="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )

    observations, _ = normalize_outcome(
        _outcome(
            parent,
            child,
            executables={"/tmp/evil.app/Contents/MacOS/evil": executable},
            code_signing={"/tmp/evil.app/Contents/MacOS/evil": signing},
        ),
        MODULE_ID,
        "1.0.0",
    )
    assert len(observations) == 2
    child_obs = next(o for o in observations if o.object_identifier == "4321")
    attributes = child_obs.attributes
    assert attributes["process"]["pid"] == 4321
    assert attributes["process"]["uid"] == 501
    assert attributes["process"]["user"] == "alice"
    assert attributes["process"]["args"] == ["--beacon"]
    assert attributes["parent"]["pid"] == 1
    assert attributes["parent"]["name"] == "launchd"
    assert attributes["parent"]["path"] == "/sbin/launchd"
    assert attributes["executable"]["exists"] is True
    assert (
        attributes["executable"]["sha256"]
        == "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    )
    assert attributes["code_signing"]["signed"] is False
    assert attributes["code_signing"]["status"] == "unsigned"
    assert attributes["code_signing"]["signer"] == "none"


def test_normalize_missing_parent():
    child = _process(pid=4321, ppid=9999, path="/tmp/evil")
    observations, _ = normalize_outcome(_outcome(child), MODULE_ID, "1.0.0")
    attributes = observations[0].attributes
    assert attributes["parent"]["pid"] is None
    assert attributes["parent"]["name"] is None


def test_normalize_unknown_code_signing():
    child = _process(path="/tmp/evil")
    observations, _ = normalize_outcome(_outcome(child), MODULE_ID, "1.0.0")
    attributes = observations[0].attributes
    assert attributes["code_signing"]["signed"] is False
    assert attributes["code_signing"]["status"] == "unknown"


def test_normalize_evidence_hashes_executable():
    tmp_path = Path(__file__).parent / "fixtures" / "ps.txt"
    digest = hashlib.sha256(tmp_path.read_bytes()).hexdigest()
    executable = ExecutableMeta(path=str(tmp_path), args=[], exists=True, sha256=digest)
    proc = _process(path=str(tmp_path))
    _, evidence = normalize_outcome(
        _outcome(proc, executables={str(tmp_path): executable}), MODULE_ID, "1.0.0"
    )
    assert len(evidence) == 1
    assert evidence[0].sha256 == digest
    assert evidence[0].original_path == str(tmp_path)
    assert evidence[0].collection_method == "hash_reference"


def test_normalize_evidence_skips_unhashed():
    proc = _process(path="/tmp/nonexistent")
    _, evidence = normalize_outcome(
        _outcome(
            proc,
            executables={
                "/tmp/nonexistent": ExecutableMeta(
                    path="/tmp/nonexistent", exists=False
                )
            },
        ),
        MODULE_ID,
        "1.0.0",
    )
    assert evidence == []


def test_normalize_outcome_empty():
    observations, evidence = normalize_outcome(ProcessOutcome(), MODULE_ID, "1.0.0")
    assert observations == []
    assert evidence == []
