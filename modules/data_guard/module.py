"""DataGuard module entry point (First.md Module 14).

Implements the :class:`core.contracts.SecurityModule` protocol: behavioral
monitoring for ransomware-like activity and possible data exfiltration.
Read-only by default: nothing is blocked, killed, ejected, or modified.
Findings are hypotheses worded as ``suspicious behavior``, never proof of
compromise.

FSEvents monitoring lifecycle (:class:`modules.data_guard.monitor.FSEventsMonitor`)
is owned by this module: start/stop, bounded queues, event-loss reporting,
restart handling, and cancellation.

Public entry points expected by the Module Manager:
- :func:`create_module` (preferred) or module-level :data:`MODULE`.
"""

from __future__ import annotations

import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Allow this module to run standalone (e.g. loaded by the Module Manager from
# any working directory) as well as under pytest from the repository root.
_HERE = Path(__file__).resolve().parent
_REPO_ROOT = _HERE.parent.parent
for _candidate in (_HERE, _REPO_ROOT):
    _candidate_str = str(_candidate)
    if _candidate_str not in sys.path:
        sys.path.insert(0, _candidate_str)

import yaml

from core.contracts import ModuleResult, Observation
from core.contracts.enums import ModuleStatus
from modules.data_guard.collectors import FileEvent
from modules.data_guard.detector import DataGuardDetector
from modules.data_guard.monitor import FSEventsMonitor

MODULE_ID = "data_guard"
MODULE_VERSION = "1.0.0"


def _utc_now() -> str:
    return datetime.now(tz=UTC).isoformat()


def _load_config() -> dict[str, Any]:
    config_path = _HERE / "config.yaml"
    if not config_path.is_file():
        return {}
    data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


class DataGuard:
    """Behavioral monitoring for ransomware-like activity and exfiltration."""

    def __init__(
        self,
        rules_dir: str | Path | None = None,
        config: dict[str, Any] | None = None,
        monitor: FSEventsMonitor | None = None,
        storage: Any = None,
    ):
        repo_root = _REPO_ROOT
        self._rules_dir = (
            Path(rules_dir) if rules_dir else repo_root / "rules" / "ransomware"
        )
        self._config = dict(config or _load_config())
        self._monitor = monitor or FSEventsMonitor(
            maxsize=int((self._config.get("monitor") or {}).get("max_queue_size", 1024))
        )
        self._detector = DataGuardDetector(
            rules_dir=self._rules_dir, config=self._config, storage=storage
        )
        self._storage = storage

    # ------------------------------------------------------------------ protocol

    def describe(self) -> dict[str, Any]:
        """Return static module metadata (First.md §5.3)."""
        return {
            "id": MODULE_ID,
            "name": "DataGuard",
            "version": MODULE_VERSION,
            "description": (
                "Behavioral monitoring for ransomware-like activity and "
                "possible data exfiltration: rapid file modification, unusual "
                "renaming, encryption indicators, mass deletion, archive "
                "creation, outbound transfer indicators, backup configuration "
                "changes, Time Machine, external storage, sensitive-directory "
                "access, and process<->file relationships. Findings are "
                "suspicious-behavior hypotheses, never confirmed ransomware or "
                "confirmed exfiltration. Read-only: no blocking, killing, "
                "ejection, or modification."
            ),
            "platform": {"os": "macos", "architectures": ["arm64", "x86_64"]},
            "execution": {"mode": "continuous", "read_only": True, "timeout": 300},
            "permissions": {
                "root": "optional",
                "full_disk_access": "optional",
                "notes": (
                    "Root and Full Disk Access are optional. Without them, "
                    "some file activity is not visible and that is reported as "
                    "a collection gap."
                ),
            },
            "dependencies": [],
            "outputs": ["observation", "event", "finding"],
            "read_only": True,
        }

    async def run(
        self, context: dict[str, Any], options: dict[str, Any] | None = None
    ) -> ModuleResult:
        """Execute DataGuard and return a schema-valid :class:`ModuleResult`.

        Supported options:

        * ``events`` — list of raw event dicts to analyze (synthetic in
          tests; from the FSEvents/native bridge in production).
        * ``window_seconds`` — analysis window (default from config).
        * ``baseline`` — per-process baseline rates from a previous run.
        * ``monitor`` — ``"start"``, ``"stop"`` or ``"status"`` to drive the
          FSEvents monitor lifecycle directly.
        * ``ingest_into_monitor`` — ingest the supplied events into the
          monitor queue as they are analyzed.
        """
        options = options or {}
        context = dict(context)
        context.setdefault("module_id", MODULE_ID)
        context.setdefault("module_version", MODULE_VERSION)
        started_at = context.get("started_at") or _utc_now()

        window_seconds = float(options.get("window_seconds") or 60)
        raw_events = options.get("events") or []
        baseline = options.get("baseline") or {}

        events: list[FileEvent] = []
        errors: list[str] = []
        for index, raw in enumerate(raw_events):
            try:
                process = raw.get("process") or {}
                file_info = raw.get("file") or {}
                events.append(
                    FileEvent(
                        event_id=raw.get("event_id") or uuid.uuid4().hex,
                        timestamp=raw.get("timestamp") or _utc_now(),
                        event_type=str(raw.get("event_type", "file_modified")),
                        process={
                            "pid": process.get("pid"),
                            "name": process.get("name"),
                            "path": process.get("path"),
                            "start_time": process.get("start_time"),
                            "user": process.get("user"),
                        },
                        file={
                            "path": file_info.get("path"),
                            "size": file_info.get("size"),
                            "extension": file_info.get("extension"),
                        },
                        target_path=raw.get("target_path"),
                        bytes_transferred=raw.get("bytes_transferred"),
                        attributes=dict(raw.get("attributes") or {}),
                    )
                )
            except Exception as exc:
                errors.append(
                    f"event[{index}] unparseable: {type(exc).__name__}: {exc}"
                )

        # ------------------------------------------------------------------ detection
        summary_observations, findings = self._detector.analyze(
            events, baseline=baseline, window_seconds=window_seconds
        )

        # Raw event observations keep raw evidence separate from derived summaries.
        raw_observations: list[Observation] = []
        for event in events:
            raw_observations.append(
                Observation(
                    observation_id=uuid.uuid4().hex,
                    module_id=MODULE_ID,
                    source=event.event_type,
                    timestamp=event.timestamp,
                    object_type="file_event",
                    attributes={
                        "event_id": event.event_id,
                        "event_type": event.event_type,
                        "process": dict(event.process),
                        "file": dict(event.file),
                        "target_path": event.target_path,
                        "bytes_transferred": event.bytes_transferred,
                        **event.attributes,
                    },
                    object_identifier=str(
                        (event.file or {}).get("path") or event.event_id
                    ),
                )
            )

        observations: list[Observation] = list(raw_observations) + list(
            summary_observations
        )

        # ------------------------------------------------------------------ FSEvents monitor lifecycle
        monitor_op = str(options.get("monitor") or "").strip().lower()
        if monitor_op == "start":
            await self._monitor.start()
            observations.append(
                Observation(
                    observation_id=uuid.uuid4().hex,
                    module_id=MODULE_ID,
                    source="fsevents_monitor",
                    timestamp=_utc_now(),
                    object_type="monitor_status",
                    object_identifier="fsevents_monitor",
                    attributes={"status": "started", "maxsize": self._monitor.maxsize},
                )
            )
        elif monitor_op == "stop":
            await self._monitor.stop()
            observations.append(
                Observation(
                    observation_id=uuid.uuid4().hex,
                    module_id=MODULE_ID,
                    source="fsevents_monitor",
                    timestamp=_utc_now(),
                    object_type="monitor_status",
                    object_identifier="fsevents_monitor",
                    attributes={"status": "stopped", **self._monitor.stats()},
                )
            )
        elif monitor_op == "status":
            observations.append(
                Observation(
                    observation_id=uuid.uuid4().hex,
                    module_id=MODULE_ID,
                    source="fsevents_monitor",
                    timestamp=_utc_now(),
                    object_type="monitor_status",
                    object_identifier="fsevents_monitor",
                    attributes={
                        "status": "running" if self._monitor.is_running else "stopped",
                        **self._monitor.stats(),
                    },
                )
            )

        if options.get("ingest_into_monitor") and self._monitor.is_running:
            for event in events:
                self._monitor.ingest(
                    {
                        "event_id": event.event_id,
                        "timestamp": event.timestamp,
                        "event_type": event.event_type,
                        "process": dict(event.process),
                        "file": dict(event.file),
                        "target_path": event.target_path,
                        "bytes_transferred": event.bytes_transferred,
                    }
                )

        # ------------------------------------------------------------------ shared storage
        storage = self._storage or context.get("storage")
        if storage is not None:
            try:
                for obs in observations:
                    storage.add_observation(
                        observation_id=obs.observation_id,
                        module_id=obs.module_id,
                        source=obs.source,
                        timestamp=obs.timestamp,
                        object_type=obs.object_type,
                        object_identifier=obs.object_identifier,
                        attributes=obs.attributes,
                        evidence_reference=obs.evidence_reference,
                    )
            except Exception as exc:
                errors.append(
                    f"failed to persist observations: {type(exc).__name__}: {exc}"
                )

        collection_gaps: list[Any] = []
        if (
            not events
            and not raw_events
            and monitor_op not in ("start", "stop", "status")
        ):
            collection_gaps.append(
                _gap("file_events", "no file events supplied for analysis")
            )

        status = (
            ModuleStatus.PARTIAL
            if (collection_gaps or errors)
            else ModuleStatus.SUCCESS
        )

        return ModuleResult(
            module_id=MODULE_ID,
            module_version=MODULE_VERSION,
            started_at=started_at,
            completed_at=_utc_now(),
            status=status,
            observations=observations,
            findings=list(findings),
            evidence=[],
            warnings=[],
            errors=errors,
            collection_gaps=collection_gaps,
            statistics={
                "events_analyzed": len(events),
                "events_skipped": len(errors),
                "observations": len(observations),
                "findings": len(findings),
                "monitor": self._monitor.stats(),
            },
        )

    # ------------------------------------------------------------------ helpers

    def loss_report(self) -> dict[str, Any]:
        """Current FSEvents monitor event-loss report."""
        return self._monitor.loss_report()


def _gap(resource: str, reason: str, required_permission: str | None = None) -> Any:
    from core.contracts import CollectionGap

    return CollectionGap(
        resource=resource, reason=reason, required_permission=required_permission
    )


def create_module() -> DataGuard:
    """Factory used by the Module Manager to instantiate this module."""
    return DataGuard()


MODULE = DataGuard()
