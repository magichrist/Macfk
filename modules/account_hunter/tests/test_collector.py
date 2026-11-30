"""Tests for AccountHunter collectors. Synthetic fixtures only."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest
from account_hunter import collector
from account_hunter.collector import collect
from account_hunter.models import AccountOutcome

from core.execution.subprocess_runner import SubprocessResult

FIXTURES = Path(__file__).parent / "fixtures"


def _run(coro):
    return asyncio.run(coro)


# ------------------------------------------------------------------ plist parsing


def test_parse_account_plist_simple_keys():
    parsed = collector._parse_account_plist(FIXTURES / "users" / "alice.plist")
    assert parsed is not None
    assert parsed["username"] == "alice"
    assert parsed["uid"] == 501
    assert parsed["gid"] == 20
    assert parsed["shell"] == "/bin/zsh"
    assert parsed["home"] == "/Users/alice"
    assert parsed["realname"] == "Alice Example"
    assert parsed["created"] == "1700000000"


def test_parse_account_plist_dslocal_keys():
    parsed = collector._parse_account_plist(FIXTURES / "groups" / "admin.plist")
    assert parsed is not None
    assert parsed["username"] == "admin"  # falls back to stem


def test_parse_account_plist_malformed(tmp_path):
    bad = tmp_path / "bad.plist"
    bad.write_text("<plist><dict>", encoding="utf-8")
    assert collector._parse_account_plist(bad) is None


# ------------------------------------------------------------------ account type / recency


@pytest.mark.parametrize(
    "username,uid,expected",
    [
        ("_mdns", 65, "service"),
        ("_mbsetupuser", 499, "service"),
        ("alice", 501, "local"),
        ("eve", 503, "local"),
        ("alice", 500, "local"),  # boundary: 500 is not under the limit
        ("alice", 100, "local"),  # uid under limit but name does not start with _
    ],
)
def test_account_type(username, uid, expected):
    assert collector._account_type(username, uid) == expected


def test_recently_created():
    now = str(int(time.time()))
    assert collector._recently_created(now, 30) is True
    assert collector._recently_created("0", 30) is False
    assert collector._recently_created(None, 30) is False


# ------------------------------------------------------------------ authorized keys


def test_parse_authorized_keys():
    keys = collector._parse_authorized_keys(
        (FIXTURES / "ssh" / "authorized_keys" / "alice").read_text(encoding="utf-8"),
        "alice",
    )
    assert len(keys) == 1
    assert keys[0]["username"] == "alice"
    assert keys[0]["key_type"] == "ssh-rsa"
    assert keys[0]["comment"] == "alice@example"
    assert keys[0]["fingerprint"] is not None
    assert len(keys[0]["fingerprint"]) == 16


def test_parse_authorized_keys_skips_comments_and_empty():
    keys = collector._parse_authorized_keys("# comment\n\n", "alice")
    assert keys == []


# ------------------------------------------------------------------ last / who / sudo


def test_parse_last():
    entries = collector._parse_last((FIXTURES / "last.txt").read_text(encoding="utf-8"))
    assert len(entries) == 2
    assert entries[0]["username"] == "alice"
    assert entries[0]["tty"] == "ttys000"
    assert entries[0]["time"] == "Wed Nov 25 09:14"


def test_parse_sudo_log():
    entries = collector._parse_sudo_log(
        (FIXTURES / "sudo" / "sudo.log").read_text(encoding="utf-8")
    )
    assert len(entries) == 1
    assert entries[0]["user"] == "alice"
    assert entries[0]["command"] == "/usr/bin/rsync -av /Users/alice/ /Volumes/Backup/"


def test_count_failed_logins():
    count, errors = collector._count_failed_logins(fixture_dir=FIXTURES, timeout=5.0)
    assert count == 6
    assert errors == []


# ------------------------------------------------------------------ full fixture-driven collection


def test_collect_with_fixtures():
    outcome = _run(
        collect(
            {},
            {
                "fixture_dir": FIXTURES,
                "timeout_seconds": 5.0,
            },
        )
    )
    assert isinstance(outcome, AccountOutcome)
    assert outcome.errors == [], outcome.errors

    by_name = {a.username: a for a in outcome.accounts}
    assert set(by_name) == {"alice", "_mdns", "eve"}

    alice = by_name["alice"]
    assert alice.uid == 501
    assert alice.account_type == "local"
    assert alice.is_admin is False

    mdns = by_name["_mdns"]
    assert mdns.account_type == "service"

    eve = by_name["eve"]
    assert eve.uid == 503
    assert eve.is_admin is True  # member of admin group fixture
    assert eve.created_recently == collector._recently_created(eve.created, 30)

    assert outcome.admin_members == ["root", "eve"]
    assert len(outcome.ssh_keys) == 1
    assert outcome.ssh_keys[0].username == "alice"
    assert outcome.remote_login.enabled is True
    assert len(outcome.logins) == 2
    assert len(outcome.sessions) == 1
    assert len(outcome.sudo_entries) == 1
    assert outcome.sudo_entries[0].user == "alice"
    assert outcome.failed_login_count == 6


# ------------------------------------------------------------------ missing tool / timeout never crash collection


def test_dscl_fallback_when_dslocal_is_absent(monkeypatch) -> None:
    """Modern macOS has no /var/db/dslocal plists; dscl must supply accounts."""
    monkeypatch.setattr(collector, "USERS_DIR", Path("/nonexistent/dslocal/users"))
    monkeypatch.setattr(
        collector, "ADMIN_GROUP_PLIST", Path("/nonexistent/dslocal/admin.plist")
    )

    responses = {
        (".", "-list", "/Users"): "root\nalice\n",
        (".", "-list", "/Users", "UniqueID"): "root 0\nalice 501\n",
        (".", "-list", "/Users", "PrimaryGroupID"): "root 0\nalice 20\n",
        (".", "-list", "/Users", "UserShell"): "root /bin/sh\nalice /bin/zsh\n",
        (".", "-list", "/Users", "NFSHomeDirectory"): "root /var/root\nalice /Users/alice\n",
        (".", "-list", "/Users", "RealName"): "root System\nalice Alice Example\n",
        (".", "-read", "/Groups/admin", "GroupMembership"): "GroupMembership: root alice\n",
    }

    async def fake(command, **kwargs):
        key = tuple(command[1:])
        return SubprocessResult(
            command=command,
            exit_code=0,
            stdout=responses.get(key, ""),
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
        )

    monkeypatch.setattr(collector, "run_command", fake)
    outcome = _run(collector.collect())
    assert {a.username for a in outcome.accounts} == {"root", "alice"}
    alice = next(a for a in outcome.accounts if a.username == "alice")
    assert alice.uid == 501
    assert alice.shell == "/bin/zsh"
    assert outcome.admin_members == ["root", "alice"]
    assert not any("dslocal" in error for error in outcome.errors)


def test_collect_missing_tool_records_errors(monkeypatch):
    async def fake_run(
        command, *, timeout=30.0, max_output=1_048_576, capture_version=False
    ):
        return SubprocessResult(
            command=list(command),
            exit_code=None,
            stdout="",
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.0,
            error=f"executable not found: {command[0]}",
            version=None,
        )

    monkeypatch.setattr(collector, "run_command", fake_run)
    outcome = _run(collect({}, {"timeout_seconds": 5.0}))
    assert isinstance(outcome, AccountOutcome)
    assert outcome.errors, "missing tools must be recorded as errors"
    assert any("last" in e for e in outcome.errors)


def test_collect_timeout_records_error(monkeypatch):
    async def fake_run(
        command, *, timeout=30.0, max_output=1_048_576, capture_version=False
    ):
        return SubprocessResult(
            command=list(command),
            exit_code=None,
            stdout="",
            stderr="",
            timed_out=True,
            output_truncated=False,
            duration_seconds=timeout,
            error=None,
            version=None,
        )

    monkeypatch.setattr(collector, "run_command", fake_run)
    outcome = _run(collect({}, {"timeout_seconds": 0.1}))
    assert isinstance(outcome, AccountOutcome)
    assert any("last" in e for e in outcome.errors)
