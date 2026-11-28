"""Tests for AccountHunter normalization. Synthetic fixtures only."""

from __future__ import annotations

from account_hunter.models import (
    AccountMeta,
    AccountOutcome,
    LoginEntry,
    RemoteLoginMeta,
    SessionEntry,
    SshKeyMeta,
    SudoEntry,
)
from account_hunter.normalizer import MODULE_ID, normalize_outcome


def _account(**overrides):
    data = {
        "username": "alice",
        "uid": 501,
        "gid": 20,
        "shell": "/bin/zsh",
        "home": "/Users/alice",
        "realname": "Alice Example",
        "account_type": "local",
        "is_admin": False,
        "is_expected": False,
        "created": "1700000000",
        "created_recently": False,
    }
    data.update(overrides)
    return AccountMeta(**data)


def test_normalize_account_observation():
    observations = normalize_outcome(
        AccountOutcome(accounts=[_account(username="eve", is_admin=True)]),
        MODULE_ID,
        "1.0.0",
        {"expected_administrators": ["root"]},
    )
    assert len(observations) == 2  # account + remote_login (always emitted)
    obs = next(o for o in observations if o["object_type"] == "account")
    assert obs["module_id"] == MODULE_ID
    assert obs["source"] == "dslocal"
    assert obs["object_identifier"] == "eve"
    attributes = obs["attributes"]["account"]
    assert attributes["username"] == "eve"
    assert attributes["is_admin"] is True
    assert attributes["is_expected"] is False  # eve not in expected list
    assert attributes["account_type"] == "local"


def test_normalize_expected_administrator():
    observations = normalize_outcome(
        AccountOutcome(accounts=[_account(username="root", is_admin=True)]),
        MODULE_ID,
        "1.0.0",
        {"expected_administrators": ["root"]},
    )
    attributes = observations[0]["attributes"]["account"]
    assert attributes["is_expected"] is True


def test_normalize_ssh_key_expected_from_config():
    observations = normalize_outcome(
        AccountOutcome(
            ssh_keys=[
                SshKeyMeta(
                    username="alice",
                    fingerprint="deadbeefcafe",
                    key_type="ssh-rsa",
                    comment="alice@example",
                )
            ]
        ),
        MODULE_ID,
        "1.0.0",
        {"expected_ssh_keys": ["deadbeefcafe"]},
    )
    ssh_obs = next(o for o in observations if o["object_type"] == "ssh_authorized_key")
    assert ssh_obs["attributes"]["ssh"]["expected"] is True


def test_normalize_ssh_key_not_expected_by_default():
    observations = normalize_outcome(
        AccountOutcome(
            ssh_keys=[
                SshKeyMeta(
                    username="alice",
                    fingerprint="deadbeefcafe",
                    key_type="ssh-rsa",
                )
            ]
        ),
        MODULE_ID,
        "1.0.0",
    )
    ssh_obs = next(o for o in observations if o["object_type"] == "ssh_authorized_key")
    assert ssh_obs["attributes"]["ssh"]["expected"] is False


def test_normalize_remote_login_expected_from_config():
    observations = normalize_outcome(
        AccountOutcome(remote_login=RemoteLoginMeta(enabled=True)),
        MODULE_ID,
        "1.0.0",
        {"expected_remote_login": True},
    )
    rl = next(o for o in observations if o["object_type"] == "remote_login")
    assert rl["attributes"]["remote_login"]["enabled"] is True
    assert rl["attributes"]["remote_login"]["expected"] is True


def test_normalize_created_recently():
    now = str(__import__("time").time())
    observations = normalize_outcome(
        AccountOutcome(
            accounts=[_account(username="newbie", created=now, created_recently=False)]
        ),
        MODULE_ID,
        "1.0.0",
        {"recent_account_days": 30},
    )
    attributes = observations[0]["attributes"]["account"]
    assert attributes["created_recently"] is True

    observations = normalize_outcome(
        AccountOutcome(
            accounts=[_account(username="oldie", created="0", created_recently=True)]
        ),
        MODULE_ID,
        "1.0.0",
    )
    attributes = observations[0]["attributes"]["account"]
    assert attributes["created_recently"] is False


def test_normalize_login_history_sudo_session_authentication():
    observations = normalize_outcome(
        AccountOutcome(
            logins=[
                LoginEntry(username="alice", tty="ttys000", time="Wed Nov 25 09:14")
            ],
            sudo_entries=[
                SudoEntry(user="alice", tty="ttys000", command="/usr/bin/rsync")
            ],
            sessions=[
                SessionEntry(username="alice", tty="ttys000", time="2026-11-25 09:14")
            ],
            failed_login_count=7,
        ),
        MODULE_ID,
        "1.0.0",
    )
    types = {o["object_type"] for o in observations}
    assert types == {
        "remote_login",
        "login_history",
        "sudo_entry",
        "active_session",
        "authentication",
    }
    auth = next(o for o in observations if o["object_type"] == "authentication")
    assert auth["attributes"]["authentication"]["failed_count"] == 7


def test_normalize_outcome_empty():
    observations = normalize_outcome(AccountOutcome(), MODULE_ID, "1.0.0")
    assert len(observations) == 1
    assert observations[0]["object_type"] == "remote_login"
    assert observations[0]["attributes"]["remote_login"]["enabled"] is False
