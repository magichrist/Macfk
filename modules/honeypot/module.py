"""Honeypot module entry point implementing the SecurityModule protocol.

``macfk run honeypot <path>`` starts a read-only realtime watch over one file
or directory. Every open, read, write, close or metadata change detected on
that path is appended immediately to ``/var/log/hp-macfk.log`` (configurable)
and returned as an observation and a finding. The watch runs until Ctrl-C, a
configured time/event limit, or an error; it never blocks or modifies a
process, and it always terminates the child watcher.
"""

from __future__ import annotations

import asyncio
import os
import signal
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from core.contracts import (
    CollectionGap,
    Confidence,
    Finding,
    ModuleResult,
    ModuleStatus,
)

from .collector import DEFAULT_ALARM_LOG, AlarmWriter, ensure_root, watch
from .detections import finding_from_observation
from .models import HoneypotOutcome
from .normalizer import normalize_events, observation_to_model


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _failed(
    context: dict[str, Any], version: str, started_at: str, error: str
) -> ModuleResult:
    return ModuleResult(
        module_id=str(context.get("module_id", "honeypot")),
        module_version=version,
        started_at=started_at,
        completed_at=_utc_now(),
        status=ModuleStatus.FAILED,
        errors=[error],
        collection_gaps=[
            CollectionGap(resource="honeypot", reason=error, required_permission=None)
        ],
    )


def create_module():
    return Honeypot()


class Honeypot:
    def describe(self) -> dict[str, Any]:
        return {
            "id": "honeypot",
            "name": "Honeypot",
            "version": "1.0.0",
            "description": (
                "Realtime read-only watch over a file or directory. Any access "
                "(open, read, write, close, metadata change) raises an alarm in "
                "/var/log/hp-macfk.log and is reported as an observation and a "
                "finding. Requires root for fs_usage."
            ),
        }

    async def run(
        self, context: dict[str, Any], options: dict[str, Any]
    ) -> ModuleResult:
        started_at = _utc_now()
        module_id = str(context.get("module_id", "honeypot"))
        module_version = str(context.get("module_version", "1.0.0"))

        config = _load_config()
        runtime = options if isinstance(options, dict) else {}
        for key, value in runtime.items():
            if key in {"watch", "detection"} and isinstance(value, dict) and isinstance(config.get(key), dict):
                config[key].update(value)
            else:
                config[key] = value

        watch_cfg = dict(config.get("watch") or {})
        target = (
            runtime.get("target_path")
            or runtime.get("target")
            or context.get("target_path")
            or watch_cfg.get("target")
        )
        if not target:
            return _failed(
                context,
                module_version,
                started_at,
                "honeypot needs a target path: macfk run honeypot <path/to/a/file>",
            )
        target_path = str(Path(str(target)).expanduser().resolve())
        if not Path(target_path).exists():
            return _failed(
                context,
                module_version,
                started_at,
                f"honeypot target does not exist: {target_path}",
            )

        alarm_log = str(watch_cfg.get("alarm_log") or DEFAULT_ALARM_LOG)
        custom_log = str(watch_cfg.get("alarm_log") or "")
        if bool(watch_cfg.get("require_root", True)):
            is_root, diagnostic = ensure_root(custom_log or None)
            if not is_root:
                return _failed(context, module_version, started_at, diagnostic)

        alarm_dir = Path(alarm_log).parent
        if not alarm_dir.is_dir() or not os.access(alarm_dir, os.W_OK):
            return _failed(
                context,
                module_version,
                started_at,
                f"alarm log directory is not writable: {alarm_dir}. "
                "Use `-w <path>` to choose a writable alarm log.",
            )

        try:
            max_seconds = float(watch_cfg.get("max_seconds") or 0)
            max_events = int(watch_cfg.get("max_events") or 0)
        except (TypeError, ValueError) as exc:
            return _failed(
                context, module_version, started_at, f"invalid watch limits: {exc}"
            )

        operations = watch_cfg.get("operations")
        operation_set = {str(op).lower() for op in operations} if operations else None
        excluded = {
            str(name) for name in (watch_cfg.get("exclude_processes") or [])
        }
        writer = AlarmWriter(alarm_log)
        writer.prepare()
        if writer.errors:
            return _failed(context, module_version, started_at, writer.errors[0])
        stop = asyncio.Event()
        installed = self._install_signal_handlers(stop, bool(watch_cfg.get("handle_signals", True)))
        executor = runtime.get("executor")

        try:
            outcome: HoneypotOutcome = await watch(
                target_path,
                alarm_writer=writer,
                stop=stop,
                executor=executor,
                max_seconds=max_seconds,
                max_events=max_events,
                operations=operation_set,
                exclude_processes=excluded,
                verify=bool(watch_cfg.get("verify_watcher", True)),
                dedupe_seconds=float(watch_cfg.get("dedupe_seconds", 1.0) or 0),
            )
        finally:
            self._restore_signal_handlers(installed)

        observations = normalize_events(outcome.events, module_id=module_id)
        config_detection = config.get("detection") or {}
        enabled = bool(config_detection.get("enabled", True))
        confidence = str(config_detection.get("confidence") or "high").upper()
        findings: list[Finding] = []
        if enabled:
            try:
                confidence_enum = Confidence(confidence)
            except ValueError:
                confidence_enum = Confidence.HIGH
            findings = [
                finding_from_observation(observation, target_path, confidence_enum)
                for observation in observations
            ]

        collection_gaps = [
            CollectionGap(resource=gap, reason=outcome.errors[0] if outcome.errors else "watch unavailable", required_permission=None)
            for gap in outcome.gaps
        ]
        status = (
            ModuleStatus.PARTIAL
            if (collection_gaps or outcome.errors)
            else ModuleStatus.SUCCESS
        )
        warnings = list(outcome.warnings)
        if not outcome.events and status == ModuleStatus.SUCCESS:
            warnings.append("no access to the watched path was observed during this session")

        return ModuleResult(
            module_id=module_id,
            module_version=module_version,
            started_at=started_at,
            completed_at=_utc_now(),
            status=status,
            observations=[observation_to_model(o) for o in observations],
            findings=findings,
            evidence=[],
            warnings=warnings,
            errors=outcome.errors,
            collection_gaps=collection_gaps,
            statistics={
                "watch_target": target_path,
                "watch_mode": "file" if Path(target_path).is_file() else "directory",
                "watch_duration_seconds": outcome.duration_seconds,
                "watch_stop_reason": outcome.stop_reason,
                "alarms_written": outcome.alarms_written,
                "alarm_log": outcome.alarm_log,
                "access_events": len(outcome.events),
                "fs_usage_lines_unparsed": outcome.unparsed_lines,
                "alarms_deduplicated": outcome.duplicates_suppressed,
                "observations": len(observations),
                "findings": len(findings),
                "collection_gaps": len(collection_gaps),
                "tools_used": outcome.tools_used,
            },
        )

    @staticmethod
    def _install_signal_handlers(stop: asyncio.Event, enabled: bool) -> dict[int, Any]:
        """Turn Ctrl-C/SIGTERM into a graceful stop instead of a crash."""
        installed: dict[int, Any] = {}
        if not enabled:
            return installed
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return installed
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                previous = signal.getsignal(sig)
                loop.add_signal_handler(sig, stop.set)
                installed[sig] = previous
            except (NotImplementedError, ValueError, OSError, RuntimeError):
                continue
        return installed

    @staticmethod
    def _restore_signal_handlers(installed: dict[int, Any]) -> None:
        for sig, previous in installed.items():
            try:
                asyncio.get_running_loop().remove_signal_handler(sig)
                if previous is not None:
                    signal.signal(sig, previous)
            except (NotImplementedError, ValueError, OSError, RuntimeError):
                continue


def _load_config() -> dict[str, Any]:
    path = Path(__file__).resolve().parent / "config.yaml"
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}
