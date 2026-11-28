"""DataGuard behavioral detections (First.md Module 14, T-08-05).

Computes per-process file-activity baselines, flags anomalous change-rates,
correlates file activity with network activity, and evaluates the declarative
rules in ``rules/ransomware/``. All findings are explicitly worded as
``suspicious behavior`` hypotheses — never ``confirmed ransomware`` or
``confirmed exfiltration``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.contracts import Finding, Observation
from core.detection.engine import DetectionEngine
from modules.data_guard.collectors import FileEvent, collect_all

MODULE_ID = "data_guard"

_AUTHORIZED_PATH_PREFIXES = (
    "/System/Library",
    "/usr/libexec",
    "/Library/AppleInternal",
)

_DEFAULT_THRESHOLDS = {
    "modifications_per_min_anomaly": 60,
    "renames_per_min_anomaly": 30,
    "deletions_per_min_anomaly": 30,
    "archives_per_min_anomaly": 10,
    "baseline_multiplier": 10.0,
    "min_events_for_anomaly": 10,
    "large_transfer_bytes": 1073741824,
    "authorized_processes": [
        "cp",
        "rsync",
        "ditto",
        "tmutil",
        "backupd",
        "mds",
        "mdworker",
        "TrustedInstaller",
    ],
    "ransomware_extensions": [
        ".locked",
        ".encrypted",
        ".crypt",
        ".cryp1",
        ".enc",
        ".ransom",
        ".wncry",
        ".xyz",
        ".abc",
        ".zzz",
    ],
}


def _utc_now() -> str:
    from datetime import datetime

    return datetime.now(tz=UTC).isoformat()


def _new_id() -> str:
    import uuid

    return uuid.uuid4().hex


def _process_authorized(process: dict[str, Any], authorized: list[str]) -> bool:
    name = str(process.get("name", ""))
    path = str(process.get("path", ""))
    if name in authorized:
        return True
    return any(path.startswith(prefix) for prefix in _AUTHORIZED_PATH_PREFIXES)


def _suspected_encryption(
    extension_changes: list[dict[str, str]], ransomware_extensions: list[str]
) -> bool:
    extensions = {str(e).lower() for e in ransomware_extensions}
    for change in extension_changes:
        target = str(change.get("target", ""))
        if any(target.endswith(ext) for ext in extensions):
            return True
    return False


class ProcessFileBaseline:
    """Per-process baseline of file-modification rates.

    Learned from observed events; :meth:`compare` reports whether a current
    rate deviates beyond the absolute threshold or the baseline-relative
    multiplier. Stateless between runs unless a prior baseline dict is
    supplied — baselines are scoped to one host/OS build and must never be
    treated as universal (First.md §4.4).
    """

    def __init__(self, window_seconds: float = 60.0):
        self._window = window_seconds
        self._events: dict[str, list[float]] = {}

    def record(self, event: FileEvent) -> None:
        if event.event_type != "file_modified":
            return
        from modules.data_guard.collectors import _parse_timestamp

        key = f"{event.process.get('pid', '?')}:{event.process.get('name', 'unknown')}"
        self._events.setdefault(key, []).append(
            _parse_timestamp(event.timestamp).timestamp()
        )

    def rate_per_minute(self, process_key: str, now: float | None = None) -> float:

        now = now or datetime.now(tz=UTC).timestamp()
        window_start = now - self._window
        timestamps = self._events.get(process_key, [])
        count = sum(1 for t in timestamps if window_start <= t <= now)
        return count / max(self._window / 60.0, 0.001)

    def snapshot(self) -> dict[str, float]:
        return {key: self.rate_per_minute(key) for key in self._events}


class DataGuardDetector:
    """Behavioral detector backed by declarative ransomware rules."""

    def __init__(
        self,
        rules_dir: str | Path | None = None,
        config: dict[str, Any] | None = None,
        storage: Any = None,
    ):
        from pathlib import Path

        self._config = dict(_DEFAULT_THRESHOLDS)
        if config:
            detection = config.get("detection") or {}
            self._config.update(detection)
        self._rules_dir = Path(rules_dir) if rules_dir else None
        self._engine: DetectionEngine | None = None
        if self._rules_dir is not None and self._rules_dir.is_dir():
            try:
                self._engine = DetectionEngine(str(self._rules_dir), strict=False)
            except Exception:
                self._engine = None
        self._storage = storage

    # ------------------------------------------------------------------ analysis

    def analyze(
        self,
        events: list[FileEvent],
        baseline: dict[str, float] | None = None,
        window_seconds: float = 60.0,
    ) -> tuple[list[Observation], list[Finding]]:
        """Analyze events and return (summary observations, findings)."""
        baseline = dict(baseline or {})
        authorized = list(self._config.get("authorized_processes") or [])
        ransomware_extensions = list(self._config.get("ransomware_extensions") or [])

        # Raw + per-indicator summary observations (collectors are pure).
        summary_observations: list[Observation] = collect_all(
            events, window_seconds=window_seconds
        )

        # Per-process activity roll-up with baseline comparison.
        by_process: dict[str, list[FileEvent]] = {}
        for event in events:
            by_process.setdefault(
                f"{event.process.get('pid', '?')}:{event.process.get('name', 'unknown')}",
                [],
            ).append(event)

        datetime.now(tz=UTC).timestamp()
        period_start, period_end = self._bounds(events)
        duration_minutes = max(
            (period_end - period_start).total_seconds() / 60.0, 0.001
        )

        for process_key, proc_events in sorted(by_process.items()):
            process = proc_events[0].process or {}
            modifications = [e for e in proc_events if e.event_type == "file_modified"]
            renames = [e for e in proc_events if e.event_type == "file_renamed"]
            deletions = [e for e in proc_events if e.event_type == "file_deleted"]

            mod_rate = len(modifications) / duration_minutes
            ren_rate = len(renames) / duration_minutes
            del_rate = len(deletions) / duration_minutes

            base_rate = baseline.get(process_key)
            threshold = float(self._config.get("modifications_per_min_anomaly", 60))
            limit = max(
                threshold,
                (base_rate * float(self._config.get("baseline_multiplier", 10.0)))
                if base_rate
                else 0.0,
            )
            min_events = int(self._config.get("min_events_for_anomaly", 10))
            anomalous = (
                mod_rate > limit
                or ren_rate > float(self._config.get("renames_per_min_anomaly", 30))
                or del_rate > float(self._config.get("deletions_per_min_anomaly", 30))
            ) and (len(modifications) + len(renames) + len(deletions)) >= min_events

            extension_changes: list[dict[str, str]] = []
            for event in renames:
                source = str((event.file or {}).get("path", ""))
                target = str(event.target_path or "")
                if (
                    source
                    and target
                    and Path(source).suffix.lower() != Path(target).suffix.lower()
                ):
                    extension_changes.append({"source": source, "target": target})

            process_identity = dict(process)
            process_identity["authorized"] = _process_authorized(process, authorized)

            summary_observations.append(
                Observation(
                    observation_id=_new_id(),
                    module_id=MODULE_ID,
                    source="baseline_analyzer",
                    timestamp=period_end.isoformat(),
                    object_type="process_file_activity_summary",
                    object_identifier=process_key,
                    attributes={
                        "process": process_identity,
                        "process_key": process_key,
                        "baseline_rate_per_minute": round(base_rate, 2)
                        if base_rate
                        else None,
                        "modifications_per_minute": round(mod_rate, 2),
                        "renames_per_minute": round(ren_rate, 2),
                        "deletions_per_minute": round(del_rate, 2),
                        "is_anomalous": bool(anomalous),
                        "window_seconds": window_seconds,
                        "period_start": period_start.isoformat(),
                        "period_end": period_end.isoformat(),
                        "suspected_encryption": _suspected_encryption(
                            extension_changes, ransomware_extensions
                        ),
                        "extension_changes": extension_changes,
                    },
                )
            )

        # File <-> network correlation: archives plus outbound transfers in one window.
        archives = [e for e in events if e.event_type == "archive_created"]
        transfers = [e for e in events if e.event_type == "network_transfer"]
        if archives and transfers:
            total_bytes = sum(int(e.bytes_transferred or 0) for e in transfers)
            summary_observations.append(
                Observation(
                    observation_id=_new_id(),
                    module_id=MODULE_ID,
                    source="correlation_analyzer",
                    timestamp=period_end.isoformat(),
                    object_type="file_network_correlation",
                    object_identifier="archive_outbound_correlation",
                    attributes={
                        "archives": len(archives),
                        "archive_created": True,
                        "transfers": len(transfers),
                        "bytes_transferred": total_bytes,
                        "large_transfer": total_bytes
                        > float(self._config.get("large_transfer_bytes", 1073741824)),
                        "period_start": period_start.isoformat(),
                        "period_end": period_end.isoformat(),
                    },
                )
            )

        # ------------------------------------------------------------------ rule-based findings
        findings: list[Finding] = []
        if self._engine is not None:
            try:
                findings = self._engine.evaluate_many(summary_observations)
            except Exception:
                findings = []

        # Enforce the hypothesis wording contract at the detector boundary too.
        for finding in findings:
            text = f"{finding.title} {finding.description}".lower()
            if "confirmed" in text:
                finding.description = finding.description.replace(
                    "confirmed", "suspected"
                ).replace("confirmed ransomware", "suspicious behavior")

        # Persist events to shared storage if available.
        if self._storage is not None:
            try:
                for event in events:
                    self._storage.add_event(
                        event_id=event.event_id,
                        timestamp=event.timestamp,
                        event_type=event.event_type,
                        event_source="data_guard",
                        process_identity=dict(event.process),
                        object_identity=dict(event.file),
                        raw_evidence_reference=None,
                    )
            except Exception:
                pass

        return summary_observations, findings

    @staticmethod
    def _bounds(events: list[FileEvent]):
        from datetime import datetime

        from modules.data_guard.collectors import _parse_timestamp

        if not events:
            now = datetime.now(tz=UTC)
            return now, now
        times = [_parse_timestamp(e.timestamp) for e in events]
        return min(times), max(times)
