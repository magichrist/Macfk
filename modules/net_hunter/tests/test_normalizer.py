"""Tests for NetHunter normalization.

Synthetic fixtures only; nothing depends on the developer's live Mac.
"""

import jsonschema
import pytest

from core.contracts import Observation
from modules.net_hunter.models import (
    DnsConfig,
    FirewallConfig,
    NetHunterOutcome,
    NetworkInterface,
    ProxyConfig,
    RouteEntry,
    SocketRecord,
    VpnConfig,
)
from modules.net_hunter.normalizer import (
    normalize_network_config,
    normalize_outcome,
    normalize_sockets,
    observation_to_model,
)


def _socket(**overrides) -> SocketRecord:
    data = {
        "protocol": "tcp",
        "local_address": "192.168.1.5",
        "local_port": 54321,
        "remote_address": "185.220.101.1",
        "remote_port": 443,
        "state": "ESTABLISHED",
        "pid": 1234,
        "process_name": "Google",
        "process_path": "/Applications/Google.app/Contents/MacOS/Google",
        "uid": 501,
    }
    data.update(overrides)
    return SocketRecord(**data)


def _finding_schema():
    import json
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[3]
    return json.loads((repo_root / "schemas" / "observation.schema.json").read_text())


def test_normalize_sockets_produces_observations() -> None:
    records = [
        _socket(),
        _socket(
            state="LISTEN", remote_address=None, remote_port=None, local_port=54322
        ),
    ]
    observations = normalize_sockets(records)
    assert len(observations) == 2
    obs = observations[0]
    assert obs["object_type"] == "socket"
    assert obs["module_id"] == "net_hunter"
    assert obs["source"] == "lsof"
    assert obs["attributes"]["remote_address"] == "185.220.101.1"
    assert obs["attributes"]["remote_port"] == 443
    assert obs["attributes"]["pid"] == 1234
    assert obs["attributes"]["process_name"] == "Google"
    assert obs["attributes"]["is_established"] is True
    assert obs["attributes"]["is_listener"] is False
    assert obs["evidence_reference"] == "lsof:-i-n-P"


def test_normalize_sockets_listener_flag() -> None:
    records = [_socket(state="LISTEN", remote_address=None, remote_port=None)]
    observations = normalize_sockets(records)
    assert observations[0]["attributes"]["is_listener"] is True


def test_normalize_sockets_custom_module_id() -> None:
    observations = normalize_sockets([_socket()], module_id="test_hunter")
    assert observations[0]["module_id"] == "test_hunter"


def test_normalize_network_config() -> None:
    outcome = NetHunterOutcome(
        dns=DnsConfig(
            resolvers=["192.168.1.1", "8.8.8.8"], search_domains=["example.com"]
        ),
        routes=[
            RouteEntry(destination="default", gateway="192.168.1.1", interface="en0")
        ],
        interfaces=[
            NetworkInterface(name="en0", status="active", ip_address="192.168.1.5")
        ],
        firewall=FirewallConfig(enabled=True, mode="block-all"),
        proxies=[ProxyConfig(service="en0", enabled=False)],
        vpns=[VpnConfig(name="My VPN", vpn_type="IKEv2", connected=True)],
    )
    observations = normalize_network_config(outcome)
    types = [o["object_type"] for o in observations]
    assert "dns_config" in types
    assert "route" in types
    assert "network_interface" in types
    assert "firewall_config" in types
    assert "proxy_config" in types
    assert "vpn_config" in types

    dns_obs = next(o for o in observations if o["object_type"] == "dns_config")
    assert dns_obs["attributes"]["resolvers"] == ["192.168.1.1", "8.8.8.8"]


def test_normalize_outcome_includes_sockets_and_config() -> None:
    outcome = NetHunterOutcome(
        sockets=[_socket()],
        dns=DnsConfig(resolvers=["8.8.8.8"]),
    )
    observations = normalize_outcome(outcome)
    assert any(o["object_type"] == "socket" for o in observations)
    assert any(o["object_type"] == "dns_config" for o in observations)


def test_observation_to_model_validates_against_schema() -> None:
    records = [_socket()]
    observations = normalize_sockets(records)
    model = observation_to_model(observations[0])
    assert isinstance(model, Observation)
    assert model.object_type == "socket"
    assert model.module_id == "net_hunter"
    jsonschema.validate(model.model_dump(), _finding_schema())


def test_observation_to_model_invalid_raises() -> None:
    bad = {"observation_id": "x"}  # missing required fields
    with pytest.raises(Exception):
        observation_to_model(bad)
