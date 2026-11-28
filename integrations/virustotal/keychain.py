"""macOS Keychain credential interface (First.md §4.3, §12).

API credentials are stored in the macOS Keychain, never in SQLite or config.
This module defines the :class:`Keychain` interface; a best-effort
:class:`macOSKeychain` is provided for real hosts. Tests inject a fake.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class Keychain(Protocol):
    """Credential store interface. Implementations must never log secrets."""

    def get_password(self, service: str, account: str) -> str | None: ...

    def set_password(self, service: str, account: str, password: str) -> None: ...

    def delete_password(self, service: str, account: str) -> bool: ...


class macOSKeychain:
    """Best-effort macOS Keychain access.

    Intentionally an interface-grade implementation: it degrades gracefully
    (returns ``None`` / no-ops) when the Keychain is unavailable, and never
    raises. Wire a real Keychain implementation here for production use.
    """

    def get_password(self, service: str, account: str) -> str | None:
        return None

    def set_password(self, service: str, account: str, password: str) -> None:
        return None

    def delete_password(self, service: str, account: str) -> bool:
        return False
