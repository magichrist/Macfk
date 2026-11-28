"""AccountHunter module entry point implementing the SecurityModule protocol.

Implements First.md Module 10: read-only local identity and authentication
investigation. Public entry points expected by the Module Manager:
- :func:`create_module` (preferred) or module-level :data:`MODULE`.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.contracts import (
    CollectionGap,
    ModuleResult,
    ModuleStatus,
)

from .collector import collect
from .detections import AccountDetections
from .models import AccountOutcome
from .normalizer import MODULE_ID, normalize_outcome

MODULE_VERSION = "1.0.0"

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = Path(__file__).with_name("config.yaml")


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _load_config() -> dict[str, Any]:
    import yaml

    defaults = {
        "collection": {
            "sources": [
                "users",
                "admin_group",
                "ssh",
                "remote_login",
                "logins",
                "sudo",
                "sessions",
                "failed_logins",
            ],
            "timeout_seconds": 30,
        },
        "detection": {
            "enabled": True,
            "expected_administrators": ["root"],
            "expected_ssh_keys": [],
            "expected_remote_login": False,
            "recent_account_days": 30,
            "failed_login_threshold": 5,
        },
    }
    if not CONFIG_PATH.is_file():
        return defaults
    try:
        data = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}
    except Exception:
        return defaults
    if not isinstance(data, dict):
        return defaults
    merged: dict[str, Any] = {}
    for key in ("collection", "detection"):
        merged[key] = dict(defaults.get(key, {}))
        if isinstance(data.get(key), dict):
            merged[key].update(data[key])
    return merged


class AccountHunter:
    """Read-only account investigator."""

    def __init__(self) -> None:
        self.module_id = MODULE_ID
        self.module_version = MODULE_VERSION

    # ------------------------------------------------------------------ protocol

    def describe(self) -> dict[str, Any]:
        """Return static module metadata (First.md §5.3)."""
        return {
            "id": self.module_id,
            "name": "AccountHunter",
            "version": self.module_version,
            "description": (
                "Read-only local identity and authentication investigation: "
                "local users and groups, administrators, service accounts, "
                "SSH authorized keys, Remote Login state, login history, sudo "
                "activity, and active sessions."
            ),
            "platform": {"os": "macos", "architectures": ["arm64", "x86_64"]},
            "execution": {"mode": "snapshot", "read_only": True, "timeout": 180},
            "permissions": {
                "root": "optional",
                "full_disk_access": "optional",
                "notes": (
                    "Root and Full Disk Access are optional. Without them, "
                    "protected account plists and logs are reported as "
                    "collection gaps and the module reports PARTIAL instead of "
                    "failing."
                ),
            },
            "dependencies": [],
            "outputs": ["observation", "finding", "evidence_reference"],
            "read_only": True,
            "rules_dir": str(REPO_ROOT / "rules" / "accounts"),
        }

    async def run(
        self, context: dict[str, Any], options: dict[str, Any] | None = None
    ) -> ModuleResult:
        """Execute AccountHunter and return a schema-valid ModuleResult."""
        options = options or {}
        context = dict(context)
        context.setdefault("module_id", self.module_id)
        context.setdefault("module_version", self.module_version)
        started_at = context.get("started_at") or _utc_now()

        config = _load_config()
        collect_options: dict[str, Any] = dict(config.get("collection", {}))
        collect_options["fixture_dir"] = options.get("fixture_dir")

        detection_enabled = bool(
            (options.get("detection") or config.get("detection", {})).get(
                "enabled", True
            )
        )

        gaps: list[CollectionGap] = []
        errors: list[str] = []
        warnings: list[str] = []

        # ------------------------------------------------------------------ collect
        try:
            outcome: AccountOutcome = await collect(context, collect_options)
        except Exception as exc:
            errors.append(f"collection failed: {type(exc).__name__}: {exc}")
            outcome = AccountOutcome()

        gaps.extend(
            CollectionGap(
                resource=gap.get("resource", "unknown"),
                reason=gap.get("reason", "collection unavailable"),
                required_permission=gap.get("required_permission"),
            )
            for gap in outcome.gaps
        )
        errors.extend(outcome.errors)

        # ------------------------------------------------------------------ normalize
        observations = normalize_outcome(
            outcome, self.module_id, self.module_version, config.get("detection", {})
        )

        # ------------------------------------------------------------------ detect
        findings: list = []
        if detection_enabled:
            try:
                detections = AccountDetections()
                if not detections.available:
                    warnings.append(
                        f"account detection rules unavailable: {detections.load_error or 'unknown error'}"
                    )
                else:
                    findings = detections.evaluate_many(observations)
                    warnings.extend(
                        f"rejected rule {path}: {message}"
                        for path, message in detections.rejected_rules
                    )
            except Exception as exc:
                errors.append(f"detection failed: {type(exc).__name__}: {exc}")

        # ------------------------------------------------------------------ assemble result
        warnings.extend(errors)
        status = ModuleStatus.PARTIAL if gaps or errors else ModuleStatus.SUCCESS

        return ModuleResult(
            module_id=self.module_id,
            module_version=self.module_version,
            started_at=started_at,
            completed_at=_utc_now(),
            status=status,
            observations=list(observations),
            findings=list(findings),
            evidence=[],
            warnings=warnings,
            errors=errors,
            collection_gaps=list(gaps),
            statistics={
                "accounts": len(outcome.accounts),
                "admin_members": len(outcome.admin_members),
                "ssh_keys": len(outcome.ssh_keys),
                "logins": len(outcome.logins),
                "sessions": len(outcome.sessions),
                "failed_login_count": outcome.failed_login_count,
                "observations": len(observations),
                "findings": len(findings),
                "collection_gaps": len(gaps),
            },
        )


def create_module() -> AccountHunter:
    """Factory used by the Module Manager to instantiate this module."""
    return AccountHunter()


MODULE = AccountHunter()
