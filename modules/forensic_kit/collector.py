"""Read-only forensic collectors for ForensicKit (First.md Module 15).

Every collector is read-only: artifacts are copied into the evidence store
and hashed; originals are never modified. Sensitive scopes (TCC, browser
artifacts) are collected only when explicitly authorized.
"""

from __future__ import annotations

import plistlib
import sqlite3
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.contracts import CollectionGap, Observation
from core.evidence.evidence_manager import EvidenceManager
from core.execution.subprocess_runner import SubprocessResult, run_command

DEFAULT_PROFILE = "basic"

# Profiles that do not require explicit authorization. Anything not listed
# here (notably "tcc" and "browser_artifacts") is a sensitive scope.
_PROFILES: dict[str, list[str]] = {
    "basic": ["system_profile", "process_snapshot", "file_metadata"],
    "standard": [
        "system_profile",
        "process_snapshot",
        "network_snapshot",
        "persistence_collection",
        "log_export",
        "quarantine_metadata",
        "file_metadata",
    ],
    "forensic": [
        "system_profile",
        "process_snapshot",
        "network_snapshot",
        "persistence_collection",
        "log_export",
        "fsevents_artifacts",
        "quarantine_metadata",
        "app_metadata",
        "accounts",
        "extensions",
        "file_metadata",
        # Sensitive scopes — collected only when explicitly authorized:
        "tcc",
        "browser_artifacts",
    ],
}

_SENSITIVE_COLLECTORS = {"tcc", "browser_artifacts"}

_SW_VERS = "/usr/bin/sw_vers"
_UNAME = "/usr/bin/uname"
_SYSCTL = "/usr/sbin/sysctl"
_PS = "/bin/ps"
_NETSTAT = "/usr/sbin/netstat"
_LOG = "/usr/bin/log"
_XATTR = "/usr/bin/xattr"
_DSCl = "/usr/bin/dscl"
_SYSTEMEXTENSIONSCTL = "/usr/bin/systemextensionsctl"

_LAUNCHD_DIRS = [
    Path("/Library/LaunchAgents"),
    Path("/Library/LaunchDaemons"),
    Path.home() / "Library" / "LaunchAgents",
]

_TCC_DB_PATHS = [
    Path.home() / "Library" / "Application Support" / "com.apple.TCC" / "TCC.db",
    Path("/Library/Application Support/com.apple.TCC/TCC.db"),
]

_BROWSER_BUNDLE_IDS = {
    "Safari": "com.apple.Safari",
    "Chrome": "com.google.Chrome",
    "Firefox": "org.mozilla.firefox",
    "Edge": "com.microsoft.Edge",
}


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _iso_utc(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=UTC).isoformat()


@dataclass
class CollectionOutcome:
    """Result of a collection run: observations, gaps, errors, statistics."""

    observations: list[Observation] = field(default_factory=list)
    gaps: list[CollectionGap] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    statistics: dict[str, Any] = field(default_factory=dict)

    @property
    def observation_count(self) -> int:
        return len(self.observations)


class ForensicCollector:
    """Coordinates the read-only collectors for a single profile."""

    def __init__(
        self,
        evidence_manager: EvidenceManager,
        tool_version: str = "forensic_kit/1.0.0",
        config: dict[str, Any] | None = None,
        run_command=run_command,
    ):
        self._em = evidence_manager
        self._tool_version = tool_version
        self._config = dict(config or {})
        self._run_command = run_command

    # ------------------------------------------------------------------ entry point

    async def collect(
        self,
        profile: str = DEFAULT_PROFILE,
        authorized_scopes: set[str] | None = None,
    ) -> CollectionOutcome:
        """Run every collector in ``profile`` and return the combined outcome.

        ``authorized_scopes`` names the sensitive scopes the caller has
        explicitly authorized (e.g. ``{"tcc", "browser_artifacts"}``). Anything
        not authorized is skipped with an explicit collection gap — never
        silently collected.
        """
        authorized = set(authorized_scopes or set())
        configured_profiles = self._config.get("profiles") or {}
        profiles = configured_profiles if configured_profiles else _PROFILES
        collectors = list(
            profiles.get(
                profile, profiles.get(DEFAULT_PROFILE, _PROFILES[DEFAULT_PROFILE])
            )
        )
        outcome = CollectionOutcome()

        for name in collectors:
            try:
                handler = getattr(self, f"collect_{name}", None)
                if handler is None:
                    outcome.errors.append(f"unknown collector: {name}")
                    continue
                if name in _SENSITIVE_COLLECTORS and name not in authorized:
                    outcome.gaps.append(
                        CollectionGap(
                            resource=name,
                            reason=(
                                f"sensitive scope '{name}' not authorized; "
                                "collect only with explicit scope selection"
                            ),
                            required_permission="full_disk_access"
                            if name == "tcc"
                            else None,
                        )
                    )
                    continue
                partial = await handler()
                outcome.observations.extend(partial.observations)
                outcome.gaps.extend(partial.gaps)
                outcome.errors.extend(partial.errors)
                for key, value in partial.statistics.items():
                    outcome.statistics[key] = (
                        outcome.statistics.get(key, 0) + value
                        if isinstance(value, int | float)
                        else value
                    )
            except Exception as exc:
                outcome.errors.append(
                    f"collector {name} failed: {type(exc).__name__}: {exc}"
                )

        outcome.statistics["collectors_run"] = len(collectors)
        outcome.statistics["profile"] = profile
        outcome.statistics["authorized_scopes"] = sorted(authorized)
        return outcome

    # ------------------------------------------------------------------ command capture

    async def _capture_command(
        self,
        source: str,
        command: list[str],
        object_type: str,
        object_identifier: str,
        attributes: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> tuple[Observation, str | None, list[str]]:
        """Run a command, register its output as evidence, return an observation.

        Never raises: timeouts and missing executables become errors recorded
        on the returned observation's attributes instead of propagating.
        """
        errors: list[str] = []
        timeout = timeout or float(self._config.get("subprocess_timeout_seconds", 30))
        result: SubprocessResult = await self._run_command(
            command,
            timeout=timeout,
            max_output=int(self._config.get("max_output_bytes", 1_048_576)),
        )

        evidence_ref: str | None = None
        captured = (result.stdout or "") + (result.stderr or "")
        if captured or not result.succeeded:
            with tempfile.NamedTemporaryFile(
                prefix="macsoc-capture-", suffix=".txt", delete=False
            ) as handle:
                handle.write(captured.encode("utf-8", errors="replace"))
                staging = Path(handle.name)
            try:
                evidence = self._em.register_evidence(
                    source=source,
                    original_path=staging,
                    collection_method="command",
                    tool_version=self._tool_version,
                    metadata={
                        "command": " ".join(command),
                        "exit_code": result.exit_code,
                        "timed_out": result.timed_out,
                        "output_truncated": result.output_truncated,
                    },
                )
                evidence_ref = evidence.evidence_id
            except Exception as exc:
                errors.append(f"failed to register evidence for {command[0]}: {exc}")

        if not result.succeeded:
            detail = result.error or (
                f"timed out after {timeout}s" if result.timed_out else ""
            )
            errors.append(
                f"command {command[0]} exited {result.exit_code}: {detail}".strip()
            )

        observation = Observation(
            observation_id=self._em  # placeholder, replaced below
            if False
            else "",  # set below
            module_id="forensic_kit",
            source=source,
            timestamp=_utc_now(),
            object_type=object_type,
            object_identifier=object_identifier,
            attributes={
                **(attributes or {}),
                "command": " ".join(command),
                "exit_code": result.exit_code,
                "timed_out": result.timed_out,
                "output_size_bytes": len(captured),
                "collection_method": "command",
            },
            evidence_reference=evidence_ref,
        )
        observation.observation_id = uuid.uuid4().hex
        return observation, evidence_ref, errors

    # ------------------------------------------------------------------ collectors

    async def collect_system_profile(self) -> CollectionOutcome:
        """macOS version, kernel and hardware inventory (read-only commands)."""
        outcome = CollectionOutcome()
        observations: list[Observation] = []
        for command, object_identifier in (
            ([_SW_VERS], "macos_version"),
            ([_UNAME, "-a"], "kernel"),
            (
                [_SYSCTL, "-n", "hw.memsize", "hw.ncpu", "machdep.cpu.brand_string"],
                "hardware",
            ),
        ):
            obs, _, errs = await self._capture_command(
                "sw_vers/uname/sysctl",
                command,
                "system_profile",
                object_identifier,
            )
            observations.append(obs)
            outcome.errors.extend(errs)

        combined = Observation(
            observation_id=uuid.uuid4().hex,
            module_id="forensic_kit",
            source="system_profile",
            timestamp=_utc_now(),
            object_type="system_profile",
            object_identifier="this_host",
            attributes={"collectors": [o.object_identifier for o in observations]},
            evidence_reference=observations[0].evidence_reference
            if observations
            else None,
        )
        outcome.observations.append(combined)
        outcome.statistics["system_profile_commands"] = len(observations)
        return outcome

    async def collect_process_snapshot(self) -> CollectionOutcome:
        """Running process snapshot via ``ps`` (read-only)."""
        outcome = CollectionOutcome()
        obs, _, errs = await self._capture_command(
            "ps",
            [_PS, "-ax", "-o", "pid=,ppid=,uid=,user=,comm=,args=,lstart="],
            "process_snapshot",
            "running_processes",
        )
        outcome.observations.append(obs)
        outcome.errors.extend(errs)
        return outcome

    async def collect_network_snapshot(self) -> CollectionOutcome:
        """Listening sockets and connections via ``netstat`` (read-only)."""
        outcome = CollectionOutcome()
        obs, _, errs = await self._capture_command(
            "netstat",
            [_NETSTAT, "-an"],
            "network_snapshot",
            "sockets",
        )
        outcome.observations.append(obs)
        outcome.errors.extend(errs)
        return outcome

    async def collect_persistence(self) -> CollectionOutcome:
        """Launchd persistence inventory from standard launchd domains."""
        outcome = CollectionOutcome()
        items: list[dict[str, Any]] = []
        for directory in _LAUNCHD_DIRS:
            if not directory.is_dir():
                continue
            for entry in sorted(directory.iterdir()):
                if not (entry.is_file() and entry.suffix == ".plist"):
                    continue
                try:
                    data = plistlib.loads(entry.read_bytes())
                except Exception as exc:
                    outcome.gaps.append(
                        CollectionGap(
                            resource=str(entry),
                            reason=f"malformed or unreadable plist: {type(exc).__name__}: {exc}",
                        )
                    )
                    continue
                if not isinstance(data, dict):
                    continue
                try:
                    evidence = self._em.register_evidence(
                        source="launchd",
                        original_path=entry,
                        collection_method="file_copy",
                        tool_version=self._tool_version,
                        metadata={"launchd_domain": str(directory)},
                    )
                except Exception as exc:
                    outcome.errors.append(f"could not register {entry}: {exc}")
                    continue
                items.append(
                    {
                        "path": str(entry),
                        "domain": str(directory),
                        "label": data.get("Label"),
                        "program_arguments": data.get("ProgramArguments"),
                        "program": data.get("Program"),
                        "run_at_load": data.get("RunAtLoad"),
                        "kept_alive": data.get("KeepAlive"),
                        "evidence_reference": evidence.evidence_id,
                    }
                )
        outcome.observations.append(
            Observation(
                observation_id=uuid.uuid4().hex,
                module_id="forensic_kit",
                source="launchd",
                timestamp=_utc_now(),
                object_type="persistence_snapshot",
                object_identifier="launchd_domains",
                attributes={"items": items, "count": len(items)},
            )
        )
        outcome.statistics["persistence_items"] = len(items)
        return outcome

    async def collect_logs(self) -> CollectionOutcome:
        """Unified Log export over a limited time range (read-only)."""
        outcome = CollectionOutcome()
        timeout = float(self._config.get("subprocess_timeout_seconds", 30))
        obs, _, errs = await self._capture_command(
            "unified_log",
            [_LOG, "show", "--last", "1h"],
            "log_export",
            "unified_log_last_hour",
            timeout=timeout,
        )
        outcome.observations.append(obs)
        outcome.errors.extend(errs)
        if any("not authorized" in err.lower() for err in errs) or any(
            "timed out" in err.lower() for err in errs
        ):
            outcome.gaps.append(
                CollectionGap(
                    resource="unified_log",
                    reason="unified log export incomplete (permission or timeout)",
                    required_permission="full_disk_access",
                )
            )
        return outcome

    async def collect_fsevents_artifacts(self) -> CollectionOutcome:
        """FSEvents artifact metadata (directory-change notification, not parsing).

        FSEvents is a directory-hierarchy change notification mechanism, not a
        complete record of every file access or modification (First.md §8.6).
        We register the artifact files themselves without interpreting them.
        """
        outcome = CollectionOutcome()
        locations: list[Path] = [Path("/")]
        try:
            volumes = Path("/Volumes")
            if volumes.is_dir():
                locations.extend(sorted(volumes.iterdir()))
        except OSError:
            pass

        artifacts: list[dict[str, Any]] = []
        for location in locations:
            marker = location / ".fseventsd"
            if marker.is_file():
                try:
                    evidence = self._em.register_evidence(
                        source="fseventsd",
                        original_path=marker,
                        collection_method="file_copy",
                        tool_version=self._tool_version,
                    )
                    artifacts.append(
                        {
                            "path": str(marker),
                            "size": marker.stat().st_size,
                            "evidence_reference": evidence.evidence_id,
                        }
                    )
                except Exception as exc:
                    outcome.errors.append(f"could not register {marker}: {exc}")
        outcome.observations.append(
            Observation(
                observation_id=uuid.uuid4().hex,
                module_id="forensic_kit",
                source="fseventsd",
                timestamp=_utc_now(),
                object_type="fsevents_artifacts",
                object_identifier="volume_root_markers",
                attributes={"artifacts": artifacts, "count": len(artifacts)},
            )
        )
        outcome.statistics["fsevents_artifacts"] = len(artifacts)
        return outcome

    async def collect_quarantine_metadata(self) -> CollectionOutcome:
        """Quarantine attributes for a small set of user-download locations."""
        outcome = CollectionOutcome()
        locations = [Path.home() / "Downloads"]
        entries: list[dict[str, Any]] = []
        for location in locations:
            if not location.is_dir():
                continue
            for entry in sorted(location.iterdir())[:50]:
                if not entry.is_file():
                    continue
                obs, _, errs = await self._capture_command(
                    "xattr",
                    [_XATTR, "-p", "com.apple.quarantine", str(entry)],
                    "quarantine_metadata",
                    str(entry),
                )
                outcome.observations.append(obs)
                outcome.errors.extend(errs)
                entries.append(
                    {"path": str(entry), "observation": obs.observation_id or "pending"}
                )
        outcome.statistics["quarantine_entries"] = len(entries)
        return outcome

    async def collect_app_metadata(self) -> CollectionOutcome:
        """Installed application inventory from /Applications and ~/Applications."""
        outcome = CollectionOutcome()
        directories = [Path("/Applications"), Path.home() / "Applications"]
        apps: list[dict[str, Any]] = []
        for directory in directories:
            if not directory.is_dir():
                continue
            for entry in sorted(directory.iterdir()):
                if not (entry.is_dir() and entry.suffix == ".app"):
                    continue
                plist = entry / "Contents" / "Info.plist"
                bundle_id = None
                version = None
                name = None
                if plist.is_file():
                    try:
                        data = plistlib.loads(plist.read_bytes())
                        if isinstance(data, dict):
                            bundle_id = data.get("CFBundleIdentifier")
                            version = data.get("CFBundleShortVersionString")
                            name = data.get("CFBundleName")
                    except Exception:
                        outcome.gaps.append(
                            CollectionGap(
                                resource=str(plist),
                                reason="malformed Info.plist",
                            )
                        )
                try:
                    evidence = self._em.register_evidence(
                        source="application_bundle",
                        original_path=plist if plist.is_file() else entry,
                        collection_method="file_copy",
                        tool_version=self._tool_version,
                        metadata={"bundle_id": bundle_id, "version": version},
                    )
                except Exception as exc:
                    outcome.errors.append(f"could not register {entry}: {exc}")
                    continue
                apps.append(
                    {
                        "path": str(entry),
                        "name": name or entry.stem,
                        "bundle_id": bundle_id,
                        "version": version,
                        "evidence_reference": evidence.evidence_id,
                    }
                )
        outcome.observations.append(
            Observation(
                observation_id=uuid.uuid4().hex,
                module_id="forensic_kit",
                source="application_inventory",
                timestamp=_utc_now(),
                object_type="app_metadata",
                object_identifier="applications",
                attributes={"apps": apps, "count": len(apps)},
            )
        )
        outcome.statistics["apps_inventoried"] = len(apps)
        return outcome

    async def collect_accounts(self) -> CollectionOutcome:
        """Local user inventory via ``dscl`` and /etc/passwd (read-only)."""
        outcome = CollectionOutcome()
        obs, _, errs = await self._capture_command(
            "dscl",
            [_DSCl, ".", "-list", "/Users"],
            "accounts",
            "local_users",
        )
        outcome.observations.append(obs)
        outcome.errors.extend(errs)
        passwd = Path("/etc/passwd")
        if passwd.is_file():
            try:
                evidence = self._em.register_evidence(
                    source="passwd",
                    original_path=passwd,
                    collection_method="file_copy",
                    tool_version=self._tool_version,
                )
                outcome.observations.append(
                    Observation(
                        observation_id=uuid.uuid4().hex,
                        module_id="forensic_kit",
                        source="passwd",
                        timestamp=_utc_now(),
                        object_type="accounts",
                        object_identifier="/etc/passwd",
                        attributes={"evidence_reference": evidence.evidence_id},
                        evidence_reference=evidence.evidence_id,
                    )
                )
            except Exception as exc:
                outcome.errors.append(f"could not register /etc/passwd: {exc}")
        outcome.statistics["account_sources"] = 2
        return outcome

    async def collect_extensions(self) -> CollectionOutcome:
        """System extension inventory via ``systemextensionsctl`` (read-only)."""
        outcome = CollectionOutcome()
        obs, _, errs = await self._capture_command(
            "systemextensionsctl",
            [_SYSTEMEXTENSIONSCTL, "list"],
            "extensions",
            "system_extensions",
        )
        outcome.observations.append(obs)
        if errs and any("not found" in err.lower() for err in errs):
            outcome.gaps.append(
                CollectionGap(
                    resource="system_extensions",
                    reason="systemextensionsctl unavailable",
                )
            )
        outcome.errors.extend(errs)
        return outcome

    async def collect_file_metadata(
        self, paths: list[str] | None = None
    ) -> CollectionOutcome:
        """File metadata (size, mtime UTC, mode) for the supplied paths.

        Each file is registered as evidence and hashed with SHA-256. Missing
        or unreadable files become gaps/errors — never silent success.
        """
        outcome = CollectionOutcome()
        if paths is None:
            paths = [
                str(p)
                for p in self._config.get(
                    "default_file_metadata_paths",
                    ["/tmp", str(Path.home() / "Downloads")],
                )
            ]
        seen: set[str] = set()
        for path_str in paths:
            path = Path(path_str).expanduser()
            if str(path) in seen:
                continue
            seen.add(str(path))
            if not path.exists():
                outcome.gaps.append(
                    CollectionGap(
                        resource=str(path),
                        reason="path does not exist",
                    )
                )
                continue
            if not path.is_file():
                continue
            try:
                stat = path.stat()
                evidence = self._em.register_evidence(
                    source="file_metadata",
                    original_path=path,
                    collection_method="file_copy",
                    tool_version=self._tool_version,
                    metadata={
                        "mode": oct(stat.st_mode),
                        "uid": stat.st_uid,
                        "gid": stat.st_gid,
                    },
                )
                outcome.observations.append(
                    Observation(
                        observation_id="",
                        module_id="forensic_kit",
                        source="file_metadata",
                        timestamp=_iso_utc(stat.st_mtime),
                        object_type="file_metadata",
                        object_identifier=str(path),
                        attributes={
                            "path": str(path),
                            "size": stat.st_size,
                            "mtime_utc": _iso_utc(stat.st_mtime),
                            "mode": oct(stat.st_mode),
                            "uid": stat.st_uid,
                            "gid": stat.st_gid,
                            "is_symlink": path.is_symlink(),
                            "evidence_reference": evidence.evidence_id,
                        },
                        evidence_reference=evidence.evidence_id,
                    )
                )
                outcome.statistics["files_hashed"] = (
                    outcome.statistics.get("files_hashed", 0) + 1
                )
            except (OSError, PermissionError) as exc:
                outcome.gaps.append(
                    CollectionGap(
                        resource=str(path),
                        reason=f"unreadable: {type(exc).__name__}: {exc}",
                    )
                )
        return outcome

    async def collect_tcc(self) -> CollectionOutcome:
        """TCC permission evidence. Collected only when authorized (scope ``tcc``).

        Requires Full Disk Access for system TCC databases; without it we
        report a gap rather than pretending the audit is complete.
        """
        outcome = CollectionOutcome()
        rows: list[dict[str, Any]] = []
        for db_path in _TCC_DB_PATHS:
            if not db_path.is_file():
                outcome.gaps.append(
                    CollectionGap(
                        resource=str(db_path),
                        reason="TCC database not present",
                    )
                )
                continue
            try:
                connection = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
                try:
                    cursor = connection.execute(
                        "SELECT client, auth_value FROM access ORDER BY client"
                    )
                    for client, auth_value in cursor.fetchall():
                        rows.append(
                            {
                                "database": str(db_path),
                                "client": client,
                                "auth_value": auth_value,
                            }
                        )
                finally:
                    connection.close()
                try:
                    self._em.register_evidence(
                        source="tcc",
                        original_path=db_path,
                        collection_method="file_copy",
                        tool_version=self._tool_version,
                    )
                except Exception as exc:
                    outcome.errors.append(f"could not register {db_path}: {exc}")
            except (sqlite3.Error, OSError, PermissionError) as exc:
                outcome.gaps.append(
                    CollectionGap(
                        resource=str(db_path),
                        reason=f"TCC database unreadable: {type(exc).__name__}: {exc}",
                        required_permission="full_disk_access",
                    )
                )
        outcome.observations.append(
            Observation(
                observation_id="",
                module_id="forensic_kit",
                source="tcc",
                timestamp=_utc_now(),
                object_type="tcc",
                object_identifier="tcc_access_rows",
                attributes={"rows": rows, "count": len(rows)},
            )
        )
        outcome.statistics["tcc_rows"] = len(rows)
        return outcome

    async def collect_browser_artifacts(self) -> CollectionOutcome:
        """Browser application inventory only — no history, cookies, or credentials.

        Collected only when authorized (scope ``browser_artifacts``). Browsing
        data itself is intentionally never read here.
        """
        outcome = CollectionOutcome()
        browsers: list[dict[str, Any]] = []
        search_dirs = [Path("/Applications"), Path.home() / "Applications"]
        for directory in search_dirs:
            if not directory.is_dir():
                continue
            for entry in sorted(directory.iterdir()):
                if not (entry.is_dir() and entry.suffix == ".app"):
                    continue
                plist = entry / "Contents" / "Info.plist"
                bundle_id = None
                name = None
                if plist.is_file():
                    try:
                        data = plistlib.loads(plist.read_bytes())
                        if isinstance(data, dict):
                            bundle_id = data.get("CFBundleIdentifier")
                            name = data.get("CFBundleName")
                    except Exception:
                        pass
                if bundle_id in _BROWSER_BUNDLE_IDS.values() or any(
                    token in entry.name.lower()
                    for token in ("chrome", "firefox", "safari", "edge")
                ):
                    browsers.append(
                        {
                            "path": str(entry),
                            "name": name or entry.stem,
                            "bundle_id": bundle_id,
                            # Support directories are listed, never opened:
                            "support_dirs": [
                                str(p)
                                for p in (
                                    Path.home() / "Library" / "Application Support"
                                ).iterdir()
                                if p.is_dir()
                            ]
                            if (
                                Path.home() / "Library" / "Application Support"
                            ).is_dir()
                            else [],
                        }
                    )
        outcome.observations.append(
            Observation(
                observation_id=uuid.uuid4().hex,
                module_id="forensic_kit",
                source="browser_inventory",
                timestamp=_utc_now(),
                object_type="browser_artifacts",
                object_identifier="browsers",
                attributes={"browsers": browsers, "count": len(browsers)},
            )
        )
        outcome.statistics["browsers_inventoried"] = len(browsers)
        return outcome
