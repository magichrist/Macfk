"""Tests for rule-driven export volume in the LogHunter module.

Synthetic JSONL fixtures only; nothing depends on the developer's live Mac.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from core.contracts import ModuleStatus
from modules.log_hunter.module import LogHunter

FIXTURE_DIR = "modules/log_hunter/tests/fixtures"


def _line(event_type: str, message: str = "ordinary chatter") -> str:
    return json.dumps(
        {
            "timestamp": "2026-01-01T10:00:00+00:00",
            "process": "example",
            "pid": 42,
            "event_type": event_type,
            "message": message,
            "user": "alice",
        }
    )


def _fixture(tmp_path: Path, lines: list[str]) -> str:
    path = tmp_path / "unified_log.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(tmp_path)


def _run(options: dict) -> object:
    return asyncio.run(
        LogHunter().run(
            {"module_id": "log_hunter", "module_version": "1.1.0"}, options
        )
    )


def test_default_export_drops_ordinary_log_chatter(tmp_path) -> None:
    lines = [_line("log_entry", f"routine message {i}") for i in range(200)]
    lines.append(_line("tcc_change", "MODIFY: bundle com.evil added"))
    result = _run({"fixture_dir": _fixture(tmp_path, lines)})

    assert result.status == ModuleStatus.SUCCESS
    stats = result.statistics
    assert stats["raw_records"] == 201
    assert stats["collected_records"] == 201
    assert stats["export_mode"] == "rule_matches"
    assert len(result.observations) == 1
    assert stats["discarded_noise"] == 200
    assert [f.rule_id for f in result.findings] == ["MAC-LOG-TCC_CHANGE"]
    assert result.observations[0].attributes["event_type"] == "tcc_change"


def test_security_events_mode_keeps_events_without_a_rule(tmp_path) -> None:
    fixture_dir = _fixture(
        tmp_path, [_line("log_entry"), _line("login", "alice logged in")]
    )
    result = _run(
        {
            "fixture_dir": fixture_dir,
            "export": {"mode": "security_events"},
        }
    )
    stats = result.statistics
    assert stats["export_mode"] == "security_events"
    assert len(result.observations) == 1
    assert result.observations[0].attributes["event_type"] == "login"
    assert stats["discarded_noise"] == 1


def test_all_mode_restores_the_verbose_export(tmp_path) -> None:
    fixture_dir = _fixture(tmp_path, [_line("log_entry", f"routine {i}") for i in range(5)])
    result = _run({"fixture_dir": fixture_dir, "export": {"mode": "all"}})
    assert len(result.observations) == 5
    assert result.statistics["export_mode"] == "all"
    assert result.findings == []


def test_export_cap_is_reported_not_silent(tmp_path) -> None:
    fixture_dir = _fixture(
        tmp_path,
        [_line("tcc_change", f"MODIFY: bundle com.evil{i} added") for i in range(10)],
    )
    result = _run({"fixture_dir": fixture_dir, "export": {"max_records": 3}})
    stats = result.statistics
    assert len(result.observations) == 3
    assert stats["export_cap"] == 3
    assert stats["export_truncated"] is True
    assert any("export cap reached" in warning for warning in result.warnings)
    # No finding may reference an observation that was capped out.
    cited = {oid for f in result.findings for oid in f.related_observations}
    available = {o.observation_id for o in result.observations}
    assert cited <= available


def test_detection_disabled_falls_back_instead_of_exporting_nothing(tmp_path) -> None:
    fixture_dir = _fixture(
        tmp_path, [_line("log_entry"), _line("login", "alice logged in")]
    )
    result = _run({"fixture_dir": fixture_dir, "detection": {"enabled": False}})
    assert result.statistics["export_mode"] == "security_events"
    assert len(result.observations) == 1
    assert any("rule evaluation unavailable" in w for w in result.warnings)
    assert result.findings == []


def test_fixture_export_is_a_small_evidence_set() -> None:
    result = _run({"fixture_dir": FIXTURE_DIR})
    stats = result.statistics
    assert result.status in (ModuleStatus.SUCCESS, ModuleStatus.PARTIAL)
    assert stats["raw_records"] == 16
    assert 0 < len(result.observations) < stats["raw_records"]
    assert stats["discarded_noise"] > 0
    assert "MAC-LOG-REPEATED_AUTH_FAILURES" in [f.rule_id for f in result.findings]
    assert any(f.rule_id.startswith("MAC-LOG-") for f in result.findings)


@pytest.mark.parametrize("mode", ["rule_matches", "security_events", "all"])
def test_export_modes_are_recorded_in_statistics(tmp_path, mode: str) -> None:
    fixture_dir = _fixture(tmp_path, [_line("tcc_change", "MODIFY: bundle x added")])
    result = _run({"fixture_dir": fixture_dir, "export": {"mode": mode}})
    assert result.statistics["export_mode"] == mode
    assert len(result.observations) == 1
