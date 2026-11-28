"""Tests for HardeningAudit collectors. Synthetic fixtures only."""

from __future__ import annotations

import asyncio
from pathlib import Path

from hardening_audit import collector
from hardening_audit.collector import (
    collect_all,
    collect_check,
    collect_configuration_profiles,
    collect_mdm,
    parse_automatic_updates,
    parse_filevault_status,
    parse_firewall_status,
    parse_gatekeeper_status,
    parse_guest_account,
    parse_remote_login,
    parse_secure_boot,
    parse_sip_status,
    resolve_checks,
)
from hardening_audit.models import CheckResult

from core.execution.subprocess_runner import SubprocessResult

FIXTURES = Path(__file__).parent / "fixtures"


def _run(coro):
    return asyncio.run(coro)


def _text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


# ------------------------------------------------------------------ parsers


def test_parse_sip_status():
    assert (
        parse_sip_status(_text("csrutil_enabled.txt"), 0, False, None)["enabled"]
        is True
    )
    assert (
        parse_sip_status(_text("csrutil_disabled.txt"), 0, False, None)["enabled"]
        is False
    )
    assert (
        parse_sip_status(_text("csrutil_error.txt"), 1, False, "failed")["enabled"]
        is None
    )


def test_parse_filevault_status():
    assert (
        parse_filevault_status(_text("fdesetup_on.txt"), 0, False, None)["enabled"]
        is True
    )
    assert (
        parse_filevault_status(_text("fdesetup_off.txt"), 0, False, None)["enabled"]
        is False
    )


def test_parse_gatekeeper_status():
    assert (
        parse_gatekeeper_status(_text("spctl_enabled.txt"), 0, False, None)["enabled"]
        is True
    )
    assert (
        parse_gatekeeper_status(_text("spctl_disabled.txt"), 0, False, None)["enabled"]
        is False
    )


def test_parse_firewall_status():
    assert (
        parse_firewall_status(_text("firewall_enabled.txt"), 0, False, None)["enabled"]
        is True
    )
    assert (
        parse_firewall_status(_text("firewall_disabled.txt"), 0, False, None)["enabled"]
        is False
    )


def test_parse_automatic_updates():
    assert (
        parse_automatic_updates(_text("defaults_on.txt"), 0, False, None)["enabled"]
        is True
    )
    assert (
        parse_automatic_updates(_text("defaults_off.txt"), 0, False, None)["enabled"]
        is False
    )


def test_parse_remote_login():
    assert (
        parse_remote_login(_text("launchctl_with_ssh.txt"), 0, False, None)["enabled"]
        is True
    )
    assert (
        parse_remote_login(_text("launchctl_without_ssh.txt"), 0, False, None)[
            "enabled"
        ]
        is False
    )


def test_parse_guest_account():
    assert (
        parse_guest_account(_text("dscl_guest_exists.txt"), 0, False, None)["enabled"]
        is True
    )


def test_parse_secure_boot():
    assert (
        parse_secure_boot(_text("csrutil_secure_boot_disabled.txt"), 0, False, None)[
            "enabled"
        ]
        is False
    )


# ------------------------------------------------------------------ checks via fake executor


class FakeExecutor:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    async def __call__(self, command, timeout=30.0, **kwargs):
        self.calls.append(list(command))
        return self.handler(command)


def _fixture_handler(fixture_name: str, exit_code: int = 0):
    def handler(command):
        return SubprocessResult(
            command=command,
            exit_code=exit_code,
            stdout=_text(fixture_name),
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
            error=None,
        )

    return handler


def test_collect_check_sip_enabled():
    executor = FakeExecutor(_fixture_handler("csrutil_enabled.txt"))
    result = _run(collect_check("sip", executor))
    assert isinstance(result, CheckResult)
    assert result.check == "sip"
    assert result.enabled is True
    assert result.source == "/usr/bin/csrutil"


def test_collect_check_unavailable_produces_gap_in_collect_all():
    def failing(command):
        return SubprocessResult(
            command=command,
            exit_code=1,
            stdout="",
            stderr="boom",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
            error="boom",
        )

    executor = FakeExecutor(failing)
    outcome = _run(collect_all(executor, checks=["sip"]))
    assert outcome.checks[0].enabled is None
    assert outcome.gaps
    assert outcome.gaps[0].resource == "hardening_check:sip"


def test_collect_all_subset():
    executor = FakeExecutor(_fixture_handler("csrutil_enabled.txt"))
    outcome = _run(collect_all(executor, checks=["sip", "filevault"]))
    assert len(outcome.checks) == 2
    assert {c.check for c in outcome.checks} == {"sip", "filevault"}


def test_resolve_checks_profiles_differ(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(
        "profile: default\nprofiles:\n  minimal:\n    checks: [sip, filevault]\n  default:\n    checks: [sip, filevault, gatekeeper]\n",
        encoding="utf-8",
    )
    minimal = resolve_checks(config, "minimal")
    default = resolve_checks(config, "default")
    assert minimal == ["sip", "filevault"]
    assert default == ["sip", "filevault", "gatekeeper"]
    assert minimal != default  # two profiles produce different results


def test_resolve_checks_default_fallback(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text("profiles: {}\n", encoding="utf-8")
    assert resolve_checks(config, "no_such_profile") == collector.DEFAULT_CHECKS


# mdm / profiles collectors


def test_collect_mdm_not_enrolled():
    executor = FakeExecutor(
        lambda command: SubprocessResult(
            command=command,
            exit_code=0,
            stdout="MDM enrollment: Not enrolled\n",
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
            error=None,
        )
    )
    mdm = _run(collect_mdm(executor))
    assert mdm["enrolled"] is False


def test_collect_configuration_profiles_count():
    output = "COMMAND_LINE_TOOLS\n_12345678-...\nSome Profile\n"
    executor = FakeExecutor(
        lambda command: SubprocessResult(
            command=command,
            exit_code=0,
            stdout=output,
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
            error=None,
        )
    )
    count = _run(collect_configuration_profiles(executor))
    assert count == 2
