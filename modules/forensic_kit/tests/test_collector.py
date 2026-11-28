"""Tests for ForensicKit collectors (agent-08, T-08-01).

Covers: profile selection, default profile excluding sensitive artifacts,
authorized scope selection, missing-source failures recorded instead of
hidden, missing-tool handling, timeout handling, and malformed input.
Synthetic fixtures only — nothing depends on the developer's live Mac.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from core.contracts import ModuleResult
from core.contracts.enums import ModuleStatus
from core.execution.subprocess_runner import SubprocessResult
from modules.forensic_kit.module import MODULE_ID, MODULE_VERSION, ForensicKit

from .conftest import FakeRunCommand, sha256_of

PS_OUTPUT = """123 1 501 alice launchd /sbin/launchd
456 123 501 alice EvilApp /Applications/Evil.app/Contents/MacOS/EvilApp
"""

PLIST = b"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.example.test</string>
  <key>Program</key><string>/usr/bin/true</string>
  <key>ProgramArguments</key><array><string>/usr/bin/true</string></array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
"""


def _run(coro):
    return asyncio.run(coro)


# ------------------------------------------------------------------ profiles


def test_default_profile_excludes_sensitive_artifacts(collector, evidence_manager):
    outcome = _run(collector.collect(profile="basic", authorized_scopes=set()))
    types = {obs.object_type for obs in outcome.observations}
    assert "tcc" not in types
    assert "browser_artifacts" not in types
    assert outcome.statistics["profile"] == "basic"
    assert len(evidence_manager.list_evidence()) >= 1


def test_forensic_profile_without_authorization_records_gaps(collector):
    outcome = _run(collector.collect(profile="forensic", authorized_scopes=set()))
    gap_resources = {gap.resource for gap in outcome.gaps}
    assert "tcc" in gap_resources
    assert "browser_artifacts" in gap_resources
    types = {obs.object_type for obs in outcome.observations}
    assert "tcc" not in types
    assert "browser_artifacts" not in types
    assert any(gap.reason and "not authorized" in gap.reason for gap in outcome.gaps)


def test_forensic_profile_with_authorization_collects_scoped_artifacts(collector):
    outcome = _run(
        collector.collect(
            profile="forensic", authorized_scopes={"tcc", "browser_artifacts"}
        )
    )
    types = {obs.object_type for obs in outcome.observations}
    assert "tcc" in types
    assert "browser_artifacts" in types


# ------------------------------------------------------------------ command capture


def test_process_snapshot_runs_command_and_registers_evidence(
    collector, evidence_manager, monkeypatch
):
    fake = FakeRunCommand(
        default=SubprocessResult(
            command=["ps"],
            exit_code=0,
            stdout=PS_OUTPUT,
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.1,
        )
    )
    monkeypatch.setattr(collector, "_run_command", fake)
    outcome = _run(collector.collect_process_snapshot())
    assert len(outcome.observations) == 1
    obs = outcome.observations[0]
    assert obs.object_type == "process_snapshot"
    assert obs.evidence_reference is not None
    assert fake.calls
    assert fake.calls[0][0][0] == "/bin/ps"
    evidence = evidence_manager.get_evidence(obs.evidence_reference)
    assert evidence is not None
    assert evidence.sha256 != "0" * 64


def test_process_snapshot_missing_tool_is_recorded_not_hidden(collector, monkeypatch):
    fake = FakeRunCommand(
        default=SubprocessResult(
            command=["ps"],
            exit_code=None,
            stdout="",
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
            error="executable not found in PATH: ps",
        )
    )
    monkeypatch.setattr(collector, "_run_command", fake)
    outcome = _run(collector.collect_process_snapshot())
    assert outcome.errors
    assert any("ps" in error for error in outcome.errors)


def test_command_timeout_is_recorded(collector, monkeypatch):
    fake = FakeRunCommand(
        default=SubprocessResult(
            command=["log"],
            exit_code=None,
            stdout="",
            stderr="",
            timed_out=True,
            output_truncated=False,
            duration_seconds=30.0,
        )
    )
    monkeypatch.setattr(collector, "_run_command", fake)
    outcome = _run(collector.collect_logs())
    assert outcome.errors or outcome.gaps


# ------------------------------------------------------------------ file metadata


def test_file_metadata_hashes_collected_artifacts(
    collector, evidence_manager, tmp_path
):
    file_a = tmp_path / "a.txt"
    file_a.write_bytes(b"synthetic artifact A")
    file_b = tmp_path / "b.log"
    file_b.write_bytes(b"synthetic artifact B" * 10)
    outcome = _run(collector.collect_file_metadata(paths=[str(file_a), str(file_b)]))
    assert len(outcome.observations) == 2
    assert outcome.statistics["files_hashed"] == 2
    for obs in outcome.observations:
        assert obs.object_type == "file_metadata"
        assert isinstance(obs.attributes["mtime_utc"], str)
        evidence = evidence_manager.get_evidence(obs.evidence_reference)
        assert evidence is not None
        assert evidence.sha256 == sha256_of(Path(obs.attributes["path"]))


def test_file_metadata_missing_path_is_a_gap_not_silent_success(collector, tmp_path):
    missing = tmp_path / "does_not_exist.txt"
    outcome = _run(collector.collect_file_metadata(paths=[str(missing)]))
    assert outcome.gaps
    assert any("does_not_exist" in (gap.resource or "") for gap in outcome.gaps)
    paths_collected = {obs.attributes.get("path") for obs in outcome.observations}
    assert str(missing) not in paths_collected


# ------------------------------------------------------------------ persistence


def test_persistence_collector_parses_synthetic_plist(collector, tmp_path, monkeypatch):
    import modules.forensic_kit.collector as collector_module

    plist_dir = tmp_path / "LaunchAgents"
    plist_dir.mkdir()
    (plist_dir / "com.example.test.plist").write_bytes(PLIST)
    monkeypatch.setattr(collector_module, "_LAUNCHD_DIRS", [plist_dir])
    outcome = _run(collector.collect_persistence())
    assert len(outcome.observations) == 1
    items = outcome.observations[0].attributes["items"]
    assert len(items) == 1
    assert items[0]["label"] == "com.example.test"
    assert items[0]["program"] == "/usr/bin/true"
    assert items[0]["evidence_reference"] is not None


def test_persistence_malformed_plist_is_a_gap_not_a_crash(
    collector, tmp_path, monkeypatch
):
    import modules.forensic_kit.collector as collector_module

    plist_dir = tmp_path / "LaunchAgents"
    plist_dir.mkdir()
    (plist_dir / "bad.plist").write_bytes(b"not a plist at all {{{")
    monkeypatch.setattr(collector_module, "_LAUNCHD_DIRS", [plist_dir])
    outcome = _run(collector.collect_persistence())
    assert outcome.gaps
    assert not outcome.errors


# ------------------------------------------------------------------ collection errors are recorded


def test_unknown_collector_is_recorded_error(collector):
    collector._config = {
        "profiles": {"weird": ["no_such_collector"]},
        "default_profile": "weird",
    }
    outcome = _run(collector.collect(profile="weird", authorized_scopes=set()))
    assert outcome.errors
    assert any("no_such_collector" in error for error in outcome.errors)


# ------------------------------------------------------------------ module run


def test_module_run_basic_profile(tmp_path):
    module = ForensicKit(evidence_root=tmp_path / "evidence_store")
    result = _run(
        module.run(
            {
                "module_id": MODULE_ID,
                "module_version": MODULE_VERSION,
                "started_at": "2026-01-01T00:00:00+00:00",
            },
            {"profile": "basic"},
        )
    )
    assert isinstance(result, ModuleResult)
    assert result.module_id == MODULE_ID
    assert result.module_version == MODULE_VERSION
    assert result.status in (ModuleStatus.SUCCESS, ModuleStatus.PARTIAL)
    assert any(obs.object_type == "system_profile" for obs in result.observations)
    assert any(obs.object_type == "evidence_manifest" for obs in result.observations)
    assert len(result.evidence) >= 1
    manifest_obs = next(
        o for o in result.observations if o.object_type == "evidence_manifest"
    )
    assert manifest_obs.evidence_reference is not None


def test_module_run_forensic_without_authorization_records_gaps(tmp_path):
    module = ForensicKit(evidence_root=tmp_path / "evidence_store")
    result = _run(
        module.run(
            {
                "module_id": MODULE_ID,
                "module_version": MODULE_VERSION,
                "started_at": "2026-01-01T00:00:00+00:00",
            },
            {"profile": "forensic"},
        )
    )
    gap_resources = {gap.resource for gap in result.collection_gaps}
    assert "tcc" in gap_resources
    assert "browser_artifacts" in gap_resources
    types = {obs.object_type for obs in result.observations}
    assert "tcc" not in types
    assert "browser_artifacts" not in types


def test_module_run_unknown_profile_falls_back_to_basic(tmp_path):
    module = ForensicKit(evidence_root=tmp_path / "evidence_store")
    result = _run(
        module.run(
            {
                "module_id": MODULE_ID,
                "module_version": MODULE_VERSION,
                "started_at": "2026-01-01T00:00:00+00:00",
            },
            {"profile": "no_such_profile"},
        )
    )
    assert result.status in (ModuleStatus.SUCCESS, ModuleStatus.PARTIAL)
    assert any(obs.object_type == "system_profile" for obs in result.observations)
