"""Internal data models for AccountHunter.

These are module-internal models used to carry collector output between the
collector, normalizer, and detection stages. They never replace the shared
contracts in ``core.contracts`` (Observation, Finding, Evidence, ...).
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class AccountMeta(BaseModel):
    """One local account."""

    username: str
    uid: int | None = None
    gid: int | None = None
    shell: str | None = None
    home: str | None = None
    realname: str | None = None
    account_type: str = "local"  # local | service
    is_admin: bool = False
    is_expected: bool = False
    created: str | None = None  # epoch seconds, when known
    created_recently: bool = False


class SshKeyMeta(BaseModel):
    """One authorized SSH key."""

    username: str
    fingerprint: str | None = None
    key_type: str | None = None
    comment: str | None = None
    expected: bool = False


class RemoteLoginMeta(BaseModel):
    """Remote Login (sshd) state."""

    enabled: bool = False
    expected: bool = False


class LoginEntry(BaseModel):
    """One ``last`` login record."""

    username: str
    tty: str | None = None
    time: str | None = None
    host: str | None = None


class SudoEntry(BaseModel):
    """One sudo log record."""

    user: str | None = None
    tty: str | None = None
    command: str | None = None
    time: str | None = None


class SessionEntry(BaseModel):
    """One active session (``who``)."""

    username: str
    tty: str | None = None
    time: str | None = None


class AccountOutcome(BaseModel):
    """Complete read-only collection outcome for one module run."""

    accounts: list[AccountMeta] = Field(default_factory=list)
    admin_members: list[str] = Field(default_factory=list)
    ssh_keys: list[SshKeyMeta] = Field(default_factory=list)
    remote_login: RemoteLoginMeta = Field(default_factory=RemoteLoginMeta)
    logins: list[LoginEntry] = Field(default_factory=list)
    sudo_entries: list[SudoEntry] = Field(default_factory=list)
    sessions: list[SessionEntry] = Field(default_factory=list)
    failed_login_count: int = 0
    gaps: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
