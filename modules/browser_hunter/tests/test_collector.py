"""Tests for BrowserHunter collection (T-05-08).

Covers browser enumeration and versions, extension manifests, native messaging
hosts, managed policies, download/quarantine metadata, browser-related
persistence, default-scope privacy (no sensitive DBs), and the opt-in forensic
profile. Synthetic fixtures only — the collector runs inside a synthetic
``home_dir`` and never touches the developer's real profile.
"""

from __future__ import annotations

import plistlib
from pathlib import Path

from modules.browser_hunter.models import BrowserCategory, BrowserInfo

from .conftest import (
    _result,
    collect_downloads,
    collector_for,
    patch_run_command,
    write_browser_app,
    write_download,
    write_extension_manifest,
    write_native_messaging_host,
    write_plain_app,
    write_policy_plist,
)


def _browser_by_id(browsers, identifier):
    return next(b for b in browsers if b.bundle_identifier == identifier)


# ------------------------------------------------------------------ enumeration


def test_enumerates_browsers_and_versions(tmp_path: Path) -> None:
    apps = tmp_path / "Applications"
    write_browser_app(
        apps / "Google Chrome.app", "com.google.Chrome", "Google Chrome", "120.0"
    )
    write_browser_app(apps / "Safari.app", "com.apple.Safari", "Safari", "17.0")
    write_plain_app(apps / "TextEdit.app")  # not a browser

    collector = collector_for(tmp_path, applications_dirs=[str(apps)])
    browsers = collector.enumerate_browsers()
    assert len(browsers) == 2

    chrome = _browser_by_id(browsers, "com.google.Chrome")
    assert chrome.category == BrowserCategory.CHROME
    assert chrome.bundle_name == "Google Chrome"
    assert chrome.version == "120.0"
    assert chrome.executable_path.endswith("Google Chrome.app/Contents/MacOS/Browser")

    safari = _browser_by_id(browsers, "com.apple.Safari")
    assert safari.category == BrowserCategory.SAFARI


def test_name_based_categorization(tmp_path: Path) -> None:
    """A browser recognizable by name even with an unknown bundle identifier."""
    apps = tmp_path / "Applications"
    write_browser_app(apps / "Firefox.app", "com.example.unknown", "Firefox", "115.0")

    collector = collector_for(tmp_path, applications_dirs=[str(apps)])
    browsers = collector.enumerate_browsers()
    assert len(browsers) == 1
    assert browsers[0].category == BrowserCategory.FIREFOX


def test_missing_applications_dir_graceful(tmp_path: Path) -> None:
    collector = collector_for(tmp_path, applications_dirs=["/nonexistent/macsoc"])
    assert collector.enumerate_browsers() == []


# ------------------------------------------------------------------ extensions


def test_extensions_read_from_manifest(tmp_path: Path) -> None:
    support = tmp_path / "Library" / "Application Support" / "Google" / "Chrome"
    write_extension_manifest(
        support,
        "com.google.Chrome",
        "extid123",
        "Bad Extension",
        "1.2",
        ["tabs", "https://*/*"],
    )

    collector = collector_for(tmp_path)
    browser = BrowserInfo(
        path="/Applications/Google Chrome.app",
        bundle_identifier="com.google.Chrome",
        category=BrowserCategory.CHROME,
    )
    extensions = collector.enumerate_extensions(browser)
    assert len(extensions) == 1
    ext = extensions[0]
    assert ext.extension_id == "extid123"
    assert ext.name == "Bad Extension"
    assert ext.version == "1.2"
    assert ext.permissions == ["tabs", "https://*/*"]


# ------------------------------------------------------------------ native messaging hosts


def test_native_messaging_hosts_read(tmp_path: Path) -> None:
    support = tmp_path / "Library" / "Application Support" / "Google" / "Chrome"
    nm_dir = support / "NativeMessagingHosts"
    write_native_messaging_host(
        nm_dir / "com.example.host.json", "Example Host", ["https://example.com"]
    )

    collector = collector_for(tmp_path)
    browser = BrowserInfo(
        path="/Applications/Google Chrome.app",
        bundle_identifier="com.google.Chrome",
        category=BrowserCategory.CHROME,
    )
    hosts = collector.enumerate_native_messaging_hosts(browser)
    assert len(hosts) == 1
    assert hosts[0].name == "Example Host"
    assert hosts[0].allowed_origins == ["https://example.com"]


# ------------------------------------------------------------------ policies


def test_policies_read_from_preferences_plist(tmp_path: Path) -> None:
    write_policy_plist(
        tmp_path / "Library" / "Preferences" / "com.google.chrome.plist",
        {"PasswordCheckEnabled": True, "URLBlocklist": ["*://evil.example/*"]},
    )

    collector = collector_for(tmp_path)
    browser = BrowserInfo(
        path="/Applications/Google Chrome.app",
        bundle_identifier="com.google.Chrome",
        category=BrowserCategory.CHROME,
    )
    policies = collector.collect_policies(browser)
    ids = {p.policy_id for p in policies}
    assert "PasswordCheckEnabled" in ids
    block = next(p for p in policies if p.policy_id == "URLBlocklist")
    assert block.value_type == "list"
    assert block.value == "<list with 1 items>"


# ------------------------------------------------------------------ downloads / quarantine


def test_downloads_quarantine_metadata(tmp_path: Path, monkeypatch) -> None:
    download = write_download(tmp_path / "Downloads" / "installer.dmg")
    patch_run_command(
        monkeypatch,
        [
            (
                lambda exe: exe.endswith("xattr"),
                _result(
                    exit_code=0,
                    stdout="00000000-0000-0000-0000-000000000000\nSafari.app\n",
                ),
            ),
            (
                lambda exe: exe.endswith("mdls"),
                _result(exit_code=0, stdout="https://example.com/installer.dmg"),
            ),
        ],
    )
    collector = collector_for(tmp_path)
    items = collect_downloads(collector)
    assert len(items) == 1
    item = items[0]
    assert item.path == str(download)
    assert item.size == len(b"download content")
    assert item.sha256 is not None
    assert item.quarantine_agent == "00000000-0000-0000-0000-000000000000"
    assert item.quarantine_origin == "https://example.com/installer.dmg"


def test_collect_downloads_empty_without_downloads_dir(tmp_path: Path) -> None:
    collector = collector_for(tmp_path)
    assert collect_downloads(collector) == []


# ------------------------------------------------------------------ privacy: default scope excludes sensitive DBs


def test_default_scope_collects_no_sensitive_databases(tmp_path: Path) -> None:
    sensitive = (
        tmp_path / "Library" / "Application Support" / "Google" / "Chrome" / "Default"
    )
    sensitive.mkdir(parents=True, exist_ok=True)
    (sensitive / "History").write_bytes(b"places database")
    (sensitive / "Cookies").write_bytes(b"cookies database")

    collector = collector_for(tmp_path, include_forensic_profile=False)
    browser = BrowserInfo(
        path="/Applications/Google Chrome.app",
        bundle_identifier="com.google.Chrome",
        category=BrowserCategory.CHROME,
    )
    dbs = collector.collect_sensitive_db_metadata([browser])
    assert dbs == []


def test_forensic_profile_lists_sensitive_db_without_reading(tmp_path: Path) -> None:
    sensitive = (
        tmp_path / "Library" / "Application Support" / "Google" / "Chrome" / "Default"
    )
    sensitive.mkdir(parents=True, exist_ok=True)
    (sensitive / "History").write_bytes(b"places database contents")

    collector = collector_for(tmp_path, include_forensic_profile=True)
    browser = BrowserInfo(
        path="/Applications/Google Chrome.app",
        bundle_identifier="com.google.Chrome",
        category=BrowserCategory.CHROME,
    )
    dbs = collector.collect_sensitive_db_metadata([browser])
    assert len(dbs) == 1
    assert dbs[0].path.endswith("Google/Chrome/Default/History")
    assert dbs[0].kind == "history"
    assert dbs[0].contents_read is False
    assert dbs[0].size == len(b"places database contents")


# ------------------------------------------------------------------ persistence


def test_browser_persistence_from_launch_agent(tmp_path: Path) -> None:
    browser_executable = str(
        tmp_path
        / "Applications"
        / "Google Chrome.app"
        / "Contents"
        / "MacOS"
        / "Browser"
    )
    browsers = [
        BrowserInfo(
            path="/Applications/Google Chrome.app",
            bundle_identifier="com.google.Chrome",
            executable_path=browser_executable,
            category=BrowserCategory.CHROME,
        )
    ]
    launch_agent_dir = tmp_path / "Library" / "LaunchAgents"
    plist = launch_agent_dir / "com.example.helper.plist"
    plist.parent.mkdir(parents=True, exist_ok=True)
    plist.write_bytes(
        plistlib.dumps(
            {
                "Label": "com.example.helper",
                "ProgramArguments": [browser_executable, "--flag"],
            }
        )
    )

    collector = collector_for(tmp_path)
    items = collector.collect_browser_persistence(browsers)
    assert len(items) == 1
    assert items[0].references_browser is True
    assert items[0].label == "com.example.helper"
