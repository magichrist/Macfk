"""AccountHunter observation normalizer.

Converts :class:`modules.account_hunter.models.AccountOutcome` into shared
observation dicts. Timestamps are UTC.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from .models import AccountMeta, AccountOutcome

MODULE_ID = "account_hunter"

_DEFAULT_EXPECTED_ADMINISTRATORS = ["root"]


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _recently_created(created: str | None, days: int) -> bool:
    if not created:
        return False
    try:
        value = float(created)
    except (TypeError, ValueError):
        return False
    try:
        moment = datetime.fromtimestamp(value, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return False
    cutoff = datetime.now(UTC) - timedelta(days=days)
    return moment >= cutoff


def _account_attributes(
    account: AccountMeta, expected_administrators: set[str], recent_days: int
) -> dict[str, Any]:
    return {
        "account": {
            "username": account.username,
            "uid": account.uid,
            "gid": account.gid,
            "shell": account.shell,
            "home": account.home,
            "realname": account.realname,
            "account_type": account.account_type,
            "is_admin": account.is_admin,
            "is_expected": account.username in expected_administrators,
            "created": account.created,
            "created_recently": _recently_created(account.created, recent_days),
        }
    }


def _observation(
    *,
    source: str,
    object_type: str,
    object_identifier: str,
    attributes: dict[str, Any],
    module_id: str,
) -> dict[str, Any]:
    return {
        "observation_id": uuid4().hex,
        "module_id": module_id,
        "source": source,
        "timestamp": _utc_now(),
        "object_type": object_type,
        "object_identifier": object_identifier,
        "attributes": attributes,
        "evidence_reference": f"{module_id}:{source}:{object_identifier}",
    }


def normalize_outcome(
    outcome: AccountOutcome,
    module_id: str = MODULE_ID,
    module_version: str = "1.0.0",
    config: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Return observation dicts for an account collection outcome.

    Detection-relevant flags (expected administrators, expected SSH keys,
    expected Remote Login state, recent-account window) come from the module
    configuration so rules stay declarative.
    """
    config = config or {}
    expected_administrators = set(
        config.get("expected_administrators", _DEFAULT_EXPECTED_ADMINISTRATORS)
    )
    expected_ssh_keys = set(config.get("expected_ssh_keys", []))
    expected_remote_login = bool(config.get("expected_remote_login", False))
    recent_days = int(config.get("recent_account_days", 30))

    observations: list[dict[str, Any]] = []

    for account in outcome.accounts:
        observations.append(
            _observation(
                source="dslocal",
                object_type="account",
                object_identifier=account.username,
                attributes=_account_attributes(
                    account, expected_administrators, recent_days
                ),
                module_id=module_id,
            )
        )

    for key in outcome.ssh_keys:
        attributes = {
            "ssh": {
                "username": key.username,
                "fingerprint": key.fingerprint,
                "key_type": key.key_type,
                "comment": key.comment,
                "expected": key.fingerprint in expected_ssh_keys
                if key.fingerprint
                else False,
            }
        }
        observations.append(
            _observation(
                source="ssh_authorized_keys",
                object_type="ssh_authorized_key",
                object_identifier=f"{key.username}:{key.fingerprint or 'unknown'}",
                attributes=attributes,
                module_id=module_id,
            )
        )

    observations.append(
        _observation(
            source="systemsetup",
            object_type="remote_login",
            object_identifier="remote_login",
            attributes={
                "remote_login": {
                    "enabled": outcome.remote_login.enabled,
                    "expected": expected_remote_login,
                }
            },
            module_id=module_id,
        )
    )

    for login in outcome.logins:
        observations.append(
            _observation(
                source="last",
                object_type="login_history",
                object_identifier=f"{login.username}:{login.tty}:{login.time or ''}",
                attributes={
                    "login": {
                        "username": login.username,
                        "tty": login.tty,
                        "time": login.time,
                        "host": login.host,
                    }
                },
                module_id=module_id,
            )
        )

    for entry in outcome.sudo_entries:
        observations.append(
            _observation(
                source="sudo_log",
                object_type="sudo_entry",
                object_identifier=f"{entry.user or 'unknown'}:{entry.command or 'unknown'}",
                attributes={
                    "sudo": {
                        "user": entry.user,
                        "tty": entry.tty,
                        "command": entry.command,
                    }
                },
                module_id=module_id,
            )
        )

    for session in outcome.sessions:
        observations.append(
            _observation(
                source="who",
                object_type="active_session",
                object_identifier=f"{session.username}:{session.tty or 'unknown'}",
                attributes={
                    "session": {
                        "username": session.username,
                        "tty": session.tty,
                        "time": session.time,
                    }
                },
                module_id=module_id,
            )
        )

    if outcome.failed_login_count:
        observations.append(
            _observation(
                source="auth_log",
                object_type="authentication",
                object_identifier="authentication",
                attributes={
                    "authentication": {"failed_count": outcome.failed_login_count}
                },
                module_id=module_id,
            )
        )

    return observations
