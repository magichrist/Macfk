"""Regression tests for live Unified Log collection.

Synthetic data only; nothing depends on the developer's live Mac.
"""

from __future__ import annotations

import asyncio
import json

from core.contracts import CollectionGap, ModuleResult, ModuleStatus
from core.execution.subprocess_runner import SubprocessResult
from core.module_manager.manager import ModuleManager
from modules.log_hunter.collector import (
    _build_log_show_command,
    _collection_failure,
    _infer_event_type,
    _parse_live_output,
    collect_logs,
)


def _result(**overrides) -> SubprocessResult:
    base = dict(
        command=["/usr/bin/log", "show"],
        exit_code=None,
        stdout="",
        stderr="",
        timed_out=False,
        output_truncated=False,
        duration_seconds=1.5,
    )
    base.update(overrides)
    return SubprocessResult(**base)


def test_build_command_uses_time_window_not_record_limit() -> None:
    cmd = _build_log_show_command(last="15m")
    assert "--last" in cmd
    assert cmd[cmd.index("--last") + 1] == "15m"
    assert cmd[0] == "/usr/bin/log"
    assert "--no-pager" in cmd
    assert "ndjson" in cmd


def test_build_command_explicit_range_wins_over_last() -> None:
    cmd = _build_log_show_command(
        start_time="2026-01-01T00:00:00+00:00", last="15m"
    )
    assert "--start" in cmd
    assert "--last" not in cmd


def test_build_command_does_not_pass_record_limit_to_last() -> None:
    cmd = _build_log_show_command(limit=50)
    assert "--last" not in cmd


def test_parse_live_output_native_json_array() -> None:
    """`log show --style json` emits one JSON array, not JSONL."""
    payload = [
        {
            "timestamp": "2026-01-01 10:00:00.000000+0000",
            "eventMessage": "authentication failure for user bob",
            "processImagePath": "/usr/sbin/sshd",
            "processID": 123,
            "userID": 501,
            "subsystem": "com.apple.opendirectoryd",
            "category": "auth",
        },
        {
            "timestamp": "2026-01-01 10:01:00+0000",
            "eventMessage": "plain message",
        },
    ]
    records = _parse_live_output(json.dumps(payload))
    assert len(records) == 2
    assert records[0].process == "sshd"
    assert records[0].pid == 123
    assert records[0].uid == 501
    assert records[0].event_type == "auth_failure"
    assert records[0].timestamp.startswith("2026-01-01T10:00:00")
    assert records[1].event_type == "log_entry"
    assert "[{" not in records[0].message


def test_parse_live_output_ndjson_skips_truncated_tail() -> None:
    """The output cap can cut the last line; it must not become a record."""
    line1 = json.dumps(
        {
            "timestamp": "2026-01-01 10:00:00.000000+0000",
            "eventMessage": "sudo: alice : TTY=ttys000",
            "processImagePath": "/usr/bin/sudo",
            "processID": 9,
        }
    )
    output = line1 + "\n" + '{"timestamp": "2026-01-01 10:00:01", "eventMess'
    records = _parse_live_output(output)
    assert len(records) == 1
    assert records[0].event_type == "sudo"
    assert records[0].process == "sudo"


def test_parse_live_output_empty() -> None:
    assert _parse_live_output("") == []
    assert _parse_live_output("  \n ") == []


def test_collection_failure_is_diagnostic_timeout() -> None:
    msg = _collection_failure(_result(timed_out=True), 60.0)
    assert "timed out after 60s" in msg
    assert "Unified Log collection failed" in msg
    assert msg.strip() != "Unified Log collection failed:"


def test_collection_failure_is_diagnostic_exit_code() -> None:
    msg = _collection_failure(_result(exit_code=1), 60.0)
    assert "exit code 1" in msg


def test_collection_failure_is_diagnostic_stderr() -> None:
    msg = _collection_failure(
        _result(exit_code=1, stderr="permission denied"), 60.0
    )
    assert "permission denied" in msg


def _fake_executor(result: SubprocessResult, calls: list | None = None):
    async def fake(cmd, *, timeout=None, max_output=None):
        if calls is not None:
            calls.append((list(cmd), timeout, max_output))
        return result

    return fake


def _ndjson(entry: dict) -> str:
    return json.dumps(entry) + "\n"


def test_build_command_includes_debug_when_requested() -> None:
    cmd = _build_log_show_command(last="1m", debug=True)
    assert "--debug" in cmd
    assert "--info" in cmd


def test_collect_logs_honours_injected_executor() -> None:
    """The executor argument must actually be used (it was ignored before)."""
    calls: list = []
    entry = {
        "timestamp": "2026-01-01 10:00:00.000000+0000",
        "eventMessage": "ordinary message",
        "processImagePath": "/usr/bin/example",
        "processID": 5,
    }
    result = _result(exit_code=0, stdout=_ndjson(entry))
    executor = _fake_executor(result, calls)
    outcome = asyncio.run(collect_logs(executor=executor, last="1m", timeout=90.0))
    assert calls and calls[0][1] == 90.0
    assert len(outcome.records) == 1
    assert outcome.window == "1m"
    assert outcome.level == "info"
    assert outcome.raw_record_count == 1


def test_custom_predicate_is_not_applied_twice() -> None:
    """A native NSPredicate must not also be treated as a regex filter."""
    entry = {
        "timestamp": "2026-01-01 10:00:00.000000+0000",
        "eventMessage": "sudo session opened for alice",
        "processImagePath": "/usr/bin/sudo",
        "processID": 9,
    }
    result = _result(exit_code=0, stdout=_ndjson(entry))
    outcome = asyncio.run(
        collect_logs(
            executor=_fake_executor(result),
            custom_predicate='process CONTAINS[c] "sudo"',
        )
    )
    assert len(outcome.records) == 1, "native predicate was re-applied as regex"


def test_truncated_capture_is_a_collection_gap() -> None:
    """A capped capture must never be reported as a complete SUCCESS."""
    result = _result(exit_code=0, stdout=_ndjson({"eventMessage": "x"}), output_truncated=True)
    outcome = asyncio.run(collect_logs(executor=_fake_executor(result)))
    assert outcome.output_truncated is True
    assert "unified_log_truncated" in outcome.gaps
    assert any("record cap" in e for e in outcome.errors)


def test_tcc_access_check_is_not_a_change() -> None:
    assert (
        _infer_event_type(
            "tccd",
            "com.apple.TCC",
            "REQUEST: tccd_uid=501, function=TCCAccessCopyInformationForBundle",
        )
        == "log_entry"
    )
    assert (
        _infer_event_type("tccd", "com.apple.TCC", "MODIFY: bundle com.evil added")
        == "tcc_change"
    )


def test_tcc_debug_state_dump_is_not_a_change() -> None:
    msg = (
        'REPLY_MSG: msg={\n\tservices=\n\t[0] = {\n\t\tgranted=true\n'
        "\t\tlast_modified=1722440002\n\t}\n}"
    )
    assert (
        _infer_event_type("tccd", "com.apple.TCC", msg) == "log_entry"
    ), "a REPLY payload with granted=true/last_modified is not a policy change"


def test_launchd_inactive_service_is_not_an_activation() -> None:
    assert (
        _infer_event_type("launchd", "com.apple.launchd", "service inactive: com.evil.x")
        == "log_entry"
    )
    assert (
        _infer_event_type("launchd", "com.apple.launchd", "service started: com.evil.x")
        == "launchd"
    )


def test_generic_crash_word_is_not_a_crash() -> None:
    assert (
        _infer_event_type("kernel", "com.apple.kernel", "crash data cached for report")
        == "log_entry"
    )
    assert (
        _infer_event_type(
            "ReportCrash", "com.apple.ReportCrash", "Crashing on exception"
        )
        == "crash"
    )


def test_auth_failure_requires_failure_phrase() -> None:
    assert _infer_event_type("opendirectoryd", "auth", "authentication failure") == "auth_failure"
    assert _infer_event_type("opendirectoryd", "auth", "authentication success") == "log_entry"


def test_module_reports_collection_scope_and_filters_noise() -> None:
    """A routine TCC access check is not a finding; statistics state scope."""
    from modules.log_hunter.module import LogHunter

    lines = [
        {
            "timestamp": "2026-01-01 10:00:00.000000+0000",
            "eventMessage": "REQUEST: tccd_uid=501 function=TCCAccessCopyInformationForBundle",
            "processImagePath": "/usr/sbin/tccd",
            "processID": 627,
            "subsystem": "com.apple.TCC",
        },
        {
            "timestamp": "2026-01-01 10:00:01.000000+0000",
            "eventMessage": "MODIFY: bundle com.evil added",
            "processImagePath": "/usr/sbin/tccd",
            "processID": 627,
            "subsystem": "com.apple.TCC",
        },
    ]
    stdout = "\n".join(json.dumps(entry) for entry in lines) + "\n"
    executor = _fake_executor(_result(exit_code=0, stdout=stdout))
    result = asyncio.run(
        LogHunter().run(
            {"module_id": "log_hunter", "module_version": "1.0.0"},
            {"executor": executor, "last": "1m"},
        )
    )
    assert [f.rule_id for f in result.findings] == ["MAC-LOG-TCC_CHANGE"]
    stats = result.statistics
    assert stats["collection_window"] == "1m"
    assert stats["collection_level"] == "info+debug"
    assert stats["output_truncated"] is False
    assert stats["raw_records"] == 2


def test_collection_gap_with_none_permission_passes_schema() -> None:
    """A gap with no known permission must not emit a false schema warning."""
    result = ModuleResult(
        module_id="log_hunter",
        module_version="1.0.0",
        started_at="2026-01-01T00:00:00+00:00",
        completed_at="2026-01-01T00:00:01+00:00",
        status=ModuleStatus.PARTIAL,
        collection_gaps=[
            CollectionGap(
                resource="unified_log",
                reason="timed out after 60s",
                required_permission=None,
            )
        ],
    )
    assert ModuleManager().validate_result(result) == []
