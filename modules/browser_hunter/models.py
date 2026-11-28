"""Internal data models for BrowserHunter.

These are module-internal models used to carry collector output between the
collector, normalizer, and detection stages. They never replace the shared
contracts in ``core.contracts`` (Observation, Finding, Evidence, ...).
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class BrowserCategory(str, Enum):
    CHROME = "chrome"
    EDGE = "edge"
    BRAVE = "brave"
    FIREFOX = "firefox"
    SAFARI = "safari"
    OPERA = "opera"
    VIVALDI = "vivaldi"
    OTHER = "other"


KNOWN_BROWSERS: dict[str, tuple[BrowserCategory, str]] = {
    # bundle identifier prefix -> (category, Application Support subdir)
    "com.google.chrome": (BrowserCategory.CHROME, "Google/Chrome"),
    "com.microsoft.edge": (BrowserCategory.EDGE, "Microsoft/Edge"),
    "com.brave.browser": (BrowserCategory.BRAVE, "BraveSoftware/Brave-Browser"),
    "org.mozilla.firefox": (BrowserCategory.FIREFOX, "Firefox"),
    "com.apple.safari": (BrowserCategory.SAFARI, "Safari"),
    "com.operasoftware.opera": (BrowserCategory.OPERA, "com.operasoftware.Opera"),
    "com.vivaldi.vivaldi": (BrowserCategory.VIVALDI, "Vivaldi"),
}

_NAME_HINTS = {
    "chrome": BrowserCategory.CHROME,
    "firefox": BrowserCategory.FIREFOX,
    "safari": BrowserCategory.SAFARI,
    "edge": BrowserCategory.EDGE,
    "brave": BrowserCategory.BRAVE,
    "opera": BrowserCategory.OPERA,
    "vivaldi": BrowserCategory.VIVALDI,
}

# Sensitive browsing databases. Never read by default; stat-only metadata is
# collected only under the explicit forensic profile.
SENSITIVE_DB_PATHS: dict[BrowserCategory, list[tuple[str, str]]] = {
    BrowserCategory.CHROME: [
        ("Google/Chrome/Default/History", "history"),
        ("Google/Chrome/Default/Cookies", "cookies"),
        ("Google/Chrome/Default/Login Data", "auth"),
        ("Google/Chrome/Default/Web Data", "autofill"),
    ],
    BrowserCategory.EDGE: [
        ("Microsoft/Edge/Default/History", "history"),
        ("Microsoft/Edge/Default/Cookies", "cookies"),
        ("Microsoft/Edge/Default/Login Data", "auth"),
    ],
    BrowserCategory.BRAVE: [
        ("BraveSoftware/Brave-Browser/Default/History", "history"),
        ("BraveSoftware/Brave-Browser/Default/Cookies", "cookies"),
    ],
    BrowserCategory.FIREFOX: [
        ("Firefox/Profiles/*/places.sqlite", "history"),
        ("Firefox/Profiles/*/cookies.sqlite", "cookies"),
        ("Firefox/Profiles/*/logins.json", "auth"),
    ],
    BrowserCategory.SAFARI: [
        ("Safari/History.plist", "history"),
    ],
}


class BrowserInfo(BaseModel):
    """A discovered installed browser."""

    path: str
    bundle_identifier: str | None = None
    bundle_name: str | None = None
    version: str | None = None
    executable_path: str | None = None
    category: BrowserCategory = BrowserCategory.OTHER


class ExtensionInfo(BaseModel):
    """A browser extension or add-on."""

    browser: str  # bundle identifier of the parent browser
    extension_id: str | None = None
    name: str | None = None
    version: str | None = None
    permissions: list[str] = Field(default_factory=list)
    path: str
    update_url: str | None = None


class NativeMessagingHost(BaseModel):
    """A native messaging host registered for a browser."""

    name: str
    path: str
    browser: str | None = None
    allowed_origins: list[str] = Field(default_factory=list)


class BrowserPolicy(BaseModel):
    """A managed browser policy read from a preferences plist."""

    policy_id: str
    source: str
    value: Any = None
    value_type: str | None = None


class BrowserPersistenceItem(BaseModel):
    """A launchd item that references a browser executable."""

    plist_path: str
    label: str | None = None
    program: str | None = None
    references_browser: bool = False


class DownloadQuarantineItem(BaseModel):
    """A downloaded file carrying quarantine metadata (read-only inspection)."""

    path: str
    size: int
    sha256: str | None = None
    quarantine_agent: str | None = None
    quarantine_origin: str | None = None


class SensitiveDbInfo(BaseModel):
    """Metadata only for a sensitive browsing database (forensic profile).

    Contents are never read; this exists solely to scope explicit forensic
    collection and to prove default scope excludes these files.
    """

    path: str
    kind: str  # history | cookies | auth | autofill
    size: int | None = None
    modified_at: str | None = None
    contents_read: bool = False


class ScanOptions(BaseModel):
    """User-configurable scan options for BrowserHunter."""

    paths: list[str] = Field(default_factory=list)
    scope: list[str] = Field(
        default_factory=lambda: [
            "browsers",
            "extensions",
            "native_messaging",
            "policies",
            "downloads_quarantine",
        ]
    )
    include_forensic_profile: bool = False  # opt-in; lists sensitive DBs only
    max_file_size: int = 50 * 1024 * 1024  # 50 MiB
    applications_dirs: list[str] = Field(
        default_factory=lambda: ["/Applications", "~/Applications"]
    )
    home_dir: str | None = None  # override for tests
