"""Module-level tests for BrowserHunter.run() (T-05-08).

Drives the module end-to-end on a synthetic profile and asserts:

- schema-valid ModuleResult with browser observations,
- default profile collects no sensitive browsing data (no
  ``browser_sensitive_db`` observations),
- explicit forensic profile lists sensitive DB metadata without reading
  contents (``contents_read`` is False).
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from core.contracts import ModuleResult
from modules.browser_hunter.module import BrowserHunter


def _run(
    module: BrowserHunter, home: Path, options: dict | None = None
) -> ModuleResult:
    return asyncio.run(
        module.run(
            {"module_id": "browser_hunter", "module_version": "1.0.0"},
            {
                "home_dir": str(home),
                "applications_dirs": [str(home / "Applications")],
                **(options or {}),
            },
        )
    )


def test_run_produces_valid_module_result(tmp_path: Path) -> None:

    apps = tmp_path / "Applications"
    (apps / "Google Chrome.app").mkdir(parents=True)
    (apps / "Google Chrome.app" / "Contents" / "MacOS").mkdir(parents=True)
    (apps / "Google Chrome.app" / "Contents" / "MacOS" / "Browser").write_bytes(
        b"binary"
    )
    plist = {
        "CFBundleIdentifier": "com.google.Chrome",
        "CFBundleName": "Google Chrome",
        "CFBundleShortVersionString": "120.0",
        "CFBundleExecutable": "Browser",
    }
    (apps / "Google Chrome.app" / "Contents" / "Info.plist").write_bytes(
        __import__("plistlib").dumps(plist)
    )

    module = BrowserHunter()
    result = _run(module, tmp_path)
    assert isinstance(result, ModuleResult)
    assert result.module_id == "browser_hunter"
    assert result.statistics["browsers"] >= 1
    assert result.statistics["observations"] >= result.statistics["browsers"]
    # Rules are shipped; a plain browser observation is not a finding.
    assert result.statistics["findings"] == 0
    assert not any("rules" in w and "not defined" in w for w in result.warnings)
    # Default scope: no sensitive database observations.
    assert not any(o.object_type == "browser_sensitive_db" for o in result.observations)
    browser_observations = [
        o for o in result.observations if o.object_type == "browser"
    ]
    assert len(browser_observations) == result.statistics["browsers"]
    chrome = next(
        o
        for o in browser_observations
        if o.attributes.get("bundle_identifier") == "com.google.Chrome"
    )
    assert chrome.attributes["version"] == "120.0"


def test_forensic_profile_lists_metadata_only(tmp_path: Path) -> None:
    import plistlib

    apps = tmp_path / "Applications"
    (apps / "Google Chrome.app" / "Contents" / "MacOS").mkdir(parents=True)
    (apps / "Google Chrome.app" / "Contents" / "MacOS" / "Browser").write_bytes(
        b"binary"
    )
    plist = {
        "CFBundleIdentifier": "com.google.Chrome",
        "CFBundleName": "Google Chrome",
        "CFBundleShortVersionString": "120.0",
        "CFBundleExecutable": "Browser",
    }
    (apps / "Google Chrome.app" / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps(plist)
    )

    sensitive = (
        tmp_path / "Library" / "Application Support" / "Google" / "Chrome" / "Default"
    )
    sensitive.mkdir(parents=True)
    (sensitive / "History").write_bytes(b"places database")

    module = BrowserHunter()
    result = _run(
        module,
        tmp_path,
        options={"include_forensic_profile": True},
    )
    db_observations = [
        o for o in result.observations if o.object_type == "browser_sensitive_db"
    ]
    assert len(db_observations) == 1
    assert db_observations[0].attributes["kind"] == "history"
    assert db_observations[0].attributes["contents_read"] is False
    assert result.statistics["sensitive_dbs"] == 1
