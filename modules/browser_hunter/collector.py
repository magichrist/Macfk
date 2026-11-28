"""BrowserHunter collector (First.md Module 16).

Collects browser security surface area, read-only:

- Installed browser enumeration and versions (from .app bundles / Info.plist)
- Extensions and add-ons: IDs, names, versions, permissions
- Native messaging hosts
- Managed browser policies (preferences plists)
- Download/quarantine metadata (xattr / mdls, read-only)
- Browser startup configuration and browser-related persistence (launchd items)
- Sensitive browsing database metadata (history/cookies/auth) — stat only,
  and only under the explicit forensic profile; never collected by default.

Privacy: browser history, cookies, and authentication databases are NOT
collected by default. The default scope never touches their contents.

Security rules:
- All plist/JSON reads are read-only parses.
- Symlinks are never followed.
- Subprocess execution (xattr / mdls) uses argument arrays via the shared runner.
"""

from __future__ import annotations

import json
import os
import plistlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.execution.subprocess_runner import run_command

from .models import (
    _NAME_HINTS,
    KNOWN_BROWSERS,
    SENSITIVE_DB_PATHS,
    BrowserCategory,
    BrowserInfo,
    BrowserPersistenceItem,
    BrowserPolicy,
    DownloadQuarantineItem,
    ExtensionInfo,
    NativeMessagingHost,
    ScanOptions,
    SensitiveDbInfo,
)

_MAX_DEPTH = 5


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _sha256_file(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_plist(path: Path) -> dict[str, Any] | None:
    """Read a plist into a dict, returning None on any error."""
    try:
        with path.open("rb") as handle:
            data = plistlib.load(handle)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _read_json(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except Exception:
        return None


def _summarize_value(value: Any) -> Any:
    """Summarize a policy value without dumping potentially large blobs."""
    if isinstance(value, dict):
        return f"<dict with {len(value)} keys>"
    if isinstance(value, list):
        return f"<list with {len(value)} items>"
    if isinstance(value, str):
        return value if len(value) <= 200 else value[:200] + "…"
    return str(value)


def _categorize(
    bundle_identifier: str, bundle_name: str
) -> tuple[BrowserCategory, str | None]:
    """Categorize a bundle by identifier, then by name. Returns (category, support subdir or None)."""
    identifier_lower = (bundle_identifier or "").lower()
    for prefix, (category, support) in KNOWN_BROWSERS.items():
        if identifier_lower == prefix or identifier_lower.startswith(prefix + "."):
            return category, support
    name_lower = (bundle_name or "").lower()
    for hint, category in _NAME_HINTS.items():
        if hint in name_lower:
            return category, None
    return BrowserCategory.OTHER, None


class BrowserCollector:
    def __init__(self, options: ScanOptions | None = None):
        self.options = options or ScanOptions()
        self._home = Path(self.options.home_dir or os.path.expanduser("~"))
        self._applications_dirs = [
            os.path.expanduser(d) for d in (self.options.applications_dirs or [])
        ]

    # ------------------------------------------------------------------ browsers

    def enumerate_browsers(self, paths: list[str] | None = None) -> list[BrowserInfo]:
        """Discover installed browsers from application directories."""
        dirs = list(paths or self._applications_dirs)
        browsers: list[BrowserInfo] = []
        for directory in dirs:
            dp = Path(directory)
            if not dp.is_dir():
                continue
            try:
                entries = sorted(dp.iterdir())
            except OSError:
                continue
            for entry in entries:
                if not (entry.is_dir() and entry.name.endswith(".app")):
                    continue
                info_plist = entry / "Contents" / "Info.plist"
                bundle = _read_plist(info_plist)
                if bundle is None:
                    continue
                identifier = bundle.get("CFBundleIdentifier") or ""
                name = bundle.get("CFBundleName") or entry.name
                category, _support = _categorize(identifier, name)
                if category == BrowserCategory.OTHER:
                    continue
                executable_name = bundle.get("CFBundleExecutable")
                browsers.append(
                    BrowserInfo(
                        path=str(entry),
                        bundle_identifier=identifier or None,
                        bundle_name=name,
                        version=bundle.get("CFBundleShortVersionString"),
                        executable_path=(
                            str(entry / "Contents" / "MacOS" / executable_name)
                            if executable_name
                            else None
                        ),
                        category=category,
                    )
                )
        return browsers

    # ------------------------------------------------------------------ extensions

    def _browser_support_root(self, browser: BrowserInfo) -> Path | None:
        if not browser.bundle_identifier:
            return None
        identifier_lower = browser.bundle_identifier.lower()
        for prefix, (_category, support) in KNOWN_BROWSERS.items():
            if identifier_lower == prefix or identifier_lower.startswith(prefix + "."):
                if support:
                    return self._home / "Library" / "Application Support" / support
                break
        # Fallback: use the bundle identifier itself.
        return (
            self._home / "Library" / "Application Support" / browser.bundle_identifier
        )

    def enumerate_extensions(self, browser: BrowserInfo) -> list[ExtensionInfo]:
        """Read extension manifests from a browser's support directory.

        Chromium-family browsers store extensions under
        <support>/Default/Extensions/<id>/<version>/manifest.json.
        """
        if "extensions" not in self.options.scope:
            return []
        root = self._browser_support_root(browser)
        if root is None or not root.is_dir():
            return []

        extensions: list[ExtensionInfo] = []
        # Chromium layout: Default/Extensions/<id>/<version>/manifest.json
        default_dir = root / "Default" / "Extensions"
        if default_dir.is_dir():
            for ext_id_dir in sorted(default_dir.iterdir()):
                if not ext_id_dir.is_dir():
                    continue
                for version_dir in sorted(ext_id_dir.iterdir()):
                    if not version_dir.is_dir():
                        continue
                    manifest = version_dir / "manifest.json"
                    if not manifest.is_file():
                        continue
                    data = _read_json(manifest)
                    if not isinstance(data, dict):
                        continue
                    extensions.append(
                        ExtensionInfo(
                            browser=browser.bundle_identifier or browser.path,
                            extension_id=data.get("id") or ext_id_dir.name,
                            name=data.get("name"),
                            version=data.get("version") or version_dir.name,
                            permissions=list(data.get("permissions") or []),
                            path=str(manifest),
                            update_url=data.get("update_url"),
                        )
                    )
        return extensions

    # ------------------------------------------------------------------ native messaging hosts

    def enumerate_native_messaging_hosts(
        self, browser: BrowserInfo
    ) -> list[NativeMessagingHost]:
        """Read native messaging host manifests (user + system-wide)."""
        if "native_messaging" not in self.options.scope:
            return []
        hosts: list[NativeMessagingHost] = []
        roots: list[Path] = []
        support = self._browser_support_root(browser)
        if support is not None:
            roots.append(support / "NativeMessagingHosts")
            roots.append(
                Path("/Library")
                / "Application Support"
                / support.name
                / "NativeMessagingHosts"
            )
        seen: set[str] = set()
        for root in roots:
            if not root.is_dir():
                continue
            try:
                entries = sorted(root.glob("*.json"))
            except OSError:
                continue
            for entry in entries:
                if str(entry) in seen or not entry.is_file():
                    continue
                seen.add(str(entry))
                data = _read_json(entry)
                if not isinstance(data, dict):
                    continue
                hosts.append(
                    NativeMessagingHost(
                        name=data.get("name") or entry.stem,
                        path=str(entry),
                        browser=browser.bundle_identifier or browser.path,
                        allowed_origins=list(data.get("allowed_origins") or []),
                    )
                )
        return hosts

    # ------------------------------------------------------------------ policies

    def collect_policies(self, browser: BrowserInfo) -> list[BrowserPolicy]:
        """Read managed browser policies from preferences plists."""
        if "policies" not in self.options.scope:
            return []
        policies: list[BrowserPolicy] = []
        identifiers: list[str] = []
        if browser.bundle_identifier:
            identifiers.append(browser.bundle_identifier)
        # Common preference domains by bundle identifier.
        if browser.bundle_identifier:
            identifiers.append(browser.bundle_identifier)
        seen: set[str] = set()
        for identifier in identifiers:
            key = identifier.lower()
            if key in seen:
                continue
            seen.add(key)
            for domain_dir in (
                self._home / "Library" / "Preferences",
                Path("/Library/Preferences"),
            ):
                plist_path = domain_dir / f"{key}.plist"
                data = _read_plist(plist_path)
                if not data:
                    continue
                for policy_id, value in data.items():
                    policies.append(
                        BrowserPolicy(
                            policy_id=str(policy_id),
                            source=str(plist_path),
                            value=_summarize_value(value),
                            value_type=type(value).__name__,
                        )
                    )
        return policies

    # ------------------------------------------------------------------ downloads / quarantine

    async def collect_downloads(self) -> list[DownloadQuarantineItem]:
        """Inspect the Downloads folder for quarantined files (read-only)."""
        if "downloads_quarantine" not in self.options.scope:
            return []
        download_dir = self._home / "Downloads"
        if not download_dir.is_dir():
            return []
        items: list[DownloadQuarantineItem] = []
        try:
            entries = self._walk_files(download_dir, max_depth=4)
        except OSError:
            entries = []
        for path in entries:
            try:
                st = path.lstat()
            except OSError:
                continue
            item = DownloadQuarantineItem(path=str(path), size=st.st_size)
            try:
                item.sha256 = (
                    _sha256_file(path)
                    if st.st_size <= self.options.max_file_size
                    else None
                )
            except OSError:
                pass
            agent, origin = await self._inspect_quarantine(path)
            item.quarantine_agent = agent
            item.quarantine_origin = origin
            items.append(item)
        return items

    async def _inspect_quarantine(self, path: Path) -> tuple[str | None, str | None]:
        agent: str | None = None
        origin: str | None = None
        xattr = await run_command(
            ["/usr/bin/xattr", "-p", "com.apple.quarantine", str(path)],
            timeout=10.0,
            max_output=4096,
        )
        if xattr.exit_code == 0 and xattr.stdout.strip():
            agent = xattr.stdout.strip().splitlines()[0] or None
        mdls = await run_command(
            ["/usr/bin/mdls", "-raw", "-name", "kMDItemWhereFromS", str(path)],
            timeout=10.0,
            max_output=4096,
        )
        if mdls.exit_code == 0 and mdls.stdout.strip():
            origin = mdls.stdout.strip().splitlines()[0] or None
        return agent, origin

    # ------------------------------------------------------------------ persistence

    def collect_browser_persistence(
        self, browsers: list[BrowserInfo]
    ) -> list[BrowserPersistenceItem]:
        """Find launchd items that reference browser executables."""
        targets: list[str] = []
        for browser in browsers:
            if browser.executable_path:
                targets.append(browser.executable_path)
            if browser.bundle_identifier:
                targets.append(browser.bundle_identifier)
        items: list[BrowserPersistenceItem] = []
        search_dirs = [
            Path("/Library/LaunchAgents"),
            Path("/Library/LaunchDaemons"),
            self._home / "Library" / "LaunchAgents",
        ]
        for directory in search_dirs:
            if not directory.is_dir():
                continue
            try:
                entries = sorted(directory.glob("*.plist"))
            except OSError:
                continue
            for plist_path in entries:
                data = _read_plist(plist_path)
                if not data:
                    continue
                label = data.get("Label")
                program = data.get("Program")
                arguments = data.get("ProgramArguments") or []
                referenced = False
                if program and any(str(program) in t for t in targets):
                    referenced = True
                if not referenced:
                    for arg in arguments:
                        if any(t and str(t) in str(arg) for t in targets):
                            referenced = True
                            break
                if referenced:
                    items.append(
                        BrowserPersistenceItem(
                            plist_path=str(plist_path),
                            label=str(label) if label else None,
                            program=str(program) if program else None,
                            references_browser=True,
                        )
                    )
        return items

    # ------------------------------------------------------------------ sensitive databases (forensic profile only)

    def collect_sensitive_db_metadata(
        self, browsers: list[BrowserInfo]
    ) -> list[SensitiveDbInfo]:
        """Stat-only metadata for sensitive browsing databases.

        Only runs when the forensic profile is explicitly opted in. Contents
        are never read.
        """
        if not self.options.include_forensic_profile:
            return []
        results: list[SensitiveDbInfo] = []
        seen: set[str] = set()
        for browser in browsers:
            entries = SENSITIVE_DB_PATHS.get(browser.category, [])
            for pattern, kind in entries:
                # Handle Firefox profile globs.
                if "*" in pattern:
                    root = self._home / "Library" / "Application Support"
                    try:
                        matches = root.glob(pattern)
                    except OSError:
                        continue
                    for match in matches:
                        if str(match) in seen or not match.is_file():
                            continue
                        seen.add(str(match))
                        results.append(self._db_info(match, kind))
                else:
                    path = self._home / "Library" / "Application Support" / pattern
                    if str(path) in seen or not path.is_file():
                        continue
                    seen.add(str(path))
                    results.append(self._db_info(path, kind))
        return results

    def _db_info(self, path: Path, kind: str) -> SensitiveDbInfo:
        size: int | None = None
        modified_at: str | None = None
        try:
            st = path.lstat()
            size = st.st_size
            modified_at = datetime.fromtimestamp(st.st_mtime, tz=UTC).isoformat()
        except OSError:
            pass
        return SensitiveDbInfo(
            path=str(path),
            kind=kind,
            size=size,
            modified_at=modified_at,
            contents_read=False,
        )

    # ------------------------------------------------------------------ helpers

    def _walk_files(self, root: Path, max_depth: int) -> list[Path]:
        files: list[Path] = []

        def walk(dir_path: Path, depth: int) -> None:
            if depth > max_depth:
                return
            try:
                entries = sorted(dir_path.iterdir())
            except OSError:
                return
            for entry in entries:
                if entry.is_symlink():
                    continue
                if entry.is_dir():
                    walk(entry, depth + 1)
                elif entry.is_file():
                    files.append(entry)

        walk(root, 1)
        return files
