"""NetHunter module entry point implementing the SecurityModule protocol.

NetHunter performs a read-only snapshot of network state: socket enumeration
with connection-to-process attribution, plus DNS, routing, interface, proxy,
VPN and firewall configuration. It is *not* continuous network surveillance
and performs no packet capture.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from core.contracts import (
    CollectionGap,
    ModuleResult,
    ModuleStatus,
)
from core.contracts.enums import ModuleStatus as _ModuleStatus  # noqa: F401 (symmetry)

from .collector import collect_all
from .detections import run_detections
from .normalizer import normalize_outcome, observation_to_model


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def create_module():
    return NetHunter()


class NetHunter:
    def describe(self) -> dict[str, Any]:
        return {
            "id": "net_hunter",
            "name": "NetHunter",
            "version": "1.0.0",
            "description": (
                "Investigates network connections and communication: socket "
                "enumeration, listening ports, DNS/routing/interface/proxy/"
                "VPN/firewall configuration, and snapshot-based detections."
            ),
        }

    async def run(
        self, context: dict[str, Any], options: dict[str, Any]
    ) -> ModuleResult:
        started_at = _utc_now()
        module_id = str(context.get("module_id", "net_hunter"))
        module_version = str(context.get("module_version", "1.0.0"))

        # Merge module config with runtime options (options take precedence).
        from .detections import _load_config

        config = _load_config()
        if isinstance(options, dict):
            config.update(options)

        executor = options.get("executor") if isinstance(options, dict) else None
        from core.execution.subprocess_runner import run_command

        if executor is None:
            executor = run_command

        outcome = await collect_all(executor=executor)
        observations = normalize_outcome(outcome, module_id=module_id)
        findings = run_detections(observations, config=config)

        collection_gaps = [
            CollectionGap(
                resource=gap,
                reason="collection source unavailable or permission restricted",
                required_permission=None,
            )
            for gap in outcome.gaps
        ]
        errors = list(outcome.errors)
        status = (
            ModuleStatus.PARTIAL
            if (collection_gaps or errors)
            else ModuleStatus.SUCCESS
        )

        return ModuleResult(
            module_id=module_id,
            module_version=module_version,
            started_at=started_at,
            completed_at=_utc_now(),
            status=status,
            observations=[observation_to_model(o) for o in observations],
            findings=findings,
            evidence=[],
            warnings=[],
            errors=errors,
            collection_gaps=collection_gaps,
            statistics={
                "sockets": len(outcome.sockets),
                "established_connections": sum(
                    1 for s in outcome.sockets if s.state == "ESTABLISHED"
                ),
                "listening_sockets": sum(
                    1 for s in outcome.sockets if s.state == "LISTEN"
                ),
                "interfaces": len(outcome.interfaces),
                "dns_resolvers": len(outcome.dns.resolvers),
                "findings": len(findings),
                "collection_gaps": len(collection_gaps),
                "tools_used": outcome.tools_used,
            },
        )
