"""Normalize raw NetHunter collection into shared observations."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from core.contracts import Observation

from .models import NetHunterOutcome


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _socket_identifier(record) -> str:
    remote = (
        f"{record.remote_address}:{record.remote_port}"
        if record.remote_address
        else "*"
    )
    state = f"[{record.state}]" if record.state else ""
    return (
        f"{record.protocol} {record.local_address}:{record.local_port}"
        f" -> {remote} {state}".strip()
    )


def normalize_sockets(records, module_id: str = "net_hunter") -> list[dict[str, Any]]:
    """Turn socket records into observation dicts.

    Connection attributes are nested under ``attributes`` so the shared
    detection engine can resolve dotted fields such as
    ``attributes.remote_address`` and ``attributes.process_name``.
    """
    observations: list[dict[str, Any]] = []
    for record in records:
        attributes = {
            "protocol": record.protocol,
            "local_address": record.local_address,
            "local_port": record.local_port,
            "remote_address": record.remote_address,
            "remote_port": record.remote_port,
            "state": record.state,
            "pid": record.pid,
            "process_name": record.process_name,
            "process_path": record.process_path,
            "uid": record.uid,
            "is_listener": record.state == "LISTEN"
            or (record.remote_address is None and record.remote_port is None),
            "is_established": record.state == "ESTABLISHED",
            "is_localhost": record.local_address in {"127.0.0.1", "::1"}
            or (
                record.remote_address in {"127.0.0.1", "::1"}
                if record.remote_address
                else False
            ),
        }
        observations.append(
            {
                "observation_id": uuid4().hex,
                "module_id": module_id,
                "source": "lsof",
                "timestamp": _utc_now(),
                "object_type": "socket",
                "object_identifier": _socket_identifier(record),
                "attributes": attributes,
                "evidence_reference": "lsof:-i-n-P",
            }
        )
    return observations


def normalize_network_config(
    outcome: NetHunterOutcome, module_id: str = "net_hunter"
) -> list[dict[str, Any]]:
    """Turn network configuration into observation dicts."""
    now = _utc_now()
    observations: list[dict[str, Any]] = []

    observations.append(
        {
            "observation_id": uuid4().hex,
            "module_id": module_id,
            "source": "scutil",
            "timestamp": now,
            "object_type": "dns_config",
            "object_identifier": "dns_resolvers",
            "attributes": {
                "resolvers": outcome.dns.resolvers,
                "search_domains": outcome.dns.search_domains,
            },
            "evidence_reference": "scutil:--dns",
        }
    )

    observations.append(
        {
            "observation_id": uuid4().hex,
            "module_id": module_id,
            "source": "netstat",
            "timestamp": now,
            "object_type": "route",
            "object_identifier": "routing_table",
            "attributes": {
                "entries": [
                    {
                        "destination": entry.destination,
                        "gateway": entry.gateway,
                        "interface": entry.interface,
                        "flags": entry.flags,
                    }
                    for entry in outcome.routes
                ]
            },
            "evidence_reference": "netstat:-rn",
        }
    )

    for interface in outcome.interfaces:
        observations.append(
            {
                "observation_id": uuid4().hex,
                "module_id": module_id,
                "source": "ifconfig",
                "timestamp": now,
                "object_type": "network_interface",
                "object_identifier": interface.name,
                "attributes": {
                    "name": interface.name,
                    "status": interface.status,
                    "ip_address": interface.ip_address,
                    "mac_address": interface.mac_address,
                    "interface_type": interface.interface_type,
                },
                "evidence_reference": "ifconfig:-a",
            }
        )

    observations.append(
        {
            "observation_id": uuid4().hex,
            "module_id": module_id,
            "source": "socketfilterfw",
            "timestamp": now,
            "object_type": "firewall_config",
            "object_identifier": "application_firewall",
            "attributes": {
                "enabled": outcome.firewall.enabled,
                "mode": outcome.firewall.mode,
                "logging_enabled": outcome.firewall.logging_enabled,
            },
            "evidence_reference": "socketfilterfw:--getglobalstate",
        }
    )

    for proxy in outcome.proxies:
        observations.append(
            {
                "observation_id": uuid4().hex,
                "module_id": module_id,
                "source": "networksetup",
                "timestamp": now,
                "object_type": "proxy_config",
                "object_identifier": proxy.service,
                "attributes": {
                    "service": proxy.service,
                    "enabled": proxy.enabled,
                    "http_proxy": proxy.http_proxy,
                    "https_proxy": proxy.https_proxy,
                },
                "evidence_reference": f"networksetup:-getproxies {proxy.service}",
            }
        )

    for vpn in outcome.vpns:
        observations.append(
            {
                "observation_id": uuid4().hex,
                "module_id": module_id,
                "source": "system_profiler",
                "timestamp": now,
                "object_type": "vpn_config",
                "object_identifier": vpn.name or "vpn",
                "attributes": {
                    "name": vpn.name,
                    "vpn_type": vpn.vpn_type,
                    "connected": vpn.connected,
                },
                "evidence_reference": "system_profiler:SPNetworkDataType",
            }
        )

    return observations


def normalize_outcome(
    outcome: NetHunterOutcome, module_id: str = "net_hunter"
) -> list[dict[str, Any]]:
    """Normalize a full :class:`NetHunterOutcome` into observation dicts."""
    observations = normalize_sockets(outcome.sockets, module_id=module_id)
    observations.extend(normalize_network_config(outcome, module_id=module_id))
    return observations


def observation_to_model(observation: dict[str, Any]) -> Observation:
    return Observation(**observation)
