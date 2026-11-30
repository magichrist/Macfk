"""Tests for NetHunter collectors.

Synthetic fixtures only; nothing depends on the developer's live Mac.
"""

import asyncio
import sys
from pathlib import Path

import pytest

from core.execution.subprocess_runner import SubprocessResult
from modules.net_hunter.collector import (
    _split_host_port,
    collect_network_config,
    collect_sockets,
    parse_firewall_state,
    parse_ifconfig_interfaces,
    parse_lsof_output,
    parse_netstat_routes,
    parse_scutil_dns,
)

FIXTURES = Path(__file__).parent / "fixtures"


def _run(coro):
    return asyncio.run(coro)


def _fake_executor(result: SubprocessResult):
    async def _executor(command, *, timeout=30.0, max_output=1_048_576):
        return result

    return _executor


# --------------------------------------------------------------------------- pure parsers


def test_parse_lsof_established_connection() -> None:
    text = (FIXTURES / "lsof_suspicious_destination.txt").read_text()
    records = parse_lsof_output(text)
    assert len(records) == 1
    record = records[0]
    assert record.protocol == "tcp"
    assert record.local_address == "192.168.1.5"
    assert record.local_port == 54321
    assert record.remote_address == "185.220.101.1"
    assert record.remote_port == 443
    assert record.state == "ESTABLISHED"
    assert record.pid == 1234
    assert record.process_name == "Google"


def test_parse_lsof_mixed() -> None:
    text = (FIXTURES / "lsof_mixed.txt").read_text()
    records = parse_lsof_output(text)
    assert len(records) == 7
    established = [r for r in records if r.state == "ESTABLISHED"]
    assert len(established) == 4
    listeners = [r for r in records if r.state == "LISTEN"]
    assert len(listeners) == 1
    assert listeners[0].local_port == 54322
    assert listeners[0].process_name == "unknown_tool"
    udp = [r for r in records if r.protocol == "udp"]
    assert len(udp) == 2


def test_parse_lsof_ignores_non_network_lines() -> None:
    text = "COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME\n"
    text += "some random header line\n"
    text += "Safari      456   alice  cwd   DIR              0x123      0t0   /Applications\n"
    assert parse_lsof_output(text) == []


def test_parse_netstat_routes() -> None:
    text = (FIXTURES / "netstat_routes.txt").read_text()
    routes = parse_netstat_routes(text)
    assert len(routes) >= 3
    default = next((r for r in routes if r.destination == "default"), None)
    assert default is not None
    assert default.gateway == "192.168.1.1"
    assert default.interface == "en0"


def test_parse_ifconfig_interfaces() -> None:
    text = (FIXTURES / "ifconfig_output.txt").read_text()
    interfaces = parse_ifconfig_interfaces(text)
    names = [iface.name for iface in interfaces]
    assert "lo0" in names
    assert "en0" in names
    assert "en1" in names
    en0 = next(i for i in interfaces if i.name == "en0")
    assert en0.ip_address == "192.168.1.5"
    assert en0.mac_address == "a8:bb:cc:dd:ee:ff"
    lo0 = next(i for i in interfaces if i.name == "lo0")
    assert lo0.ip_address == "127.0.0.1"


def test_parse_scutil_dns() -> None:
    text = (FIXTURES / "scutil_dns.txt").read_text()
    dns = parse_scutil_dns(text)
    assert dns.resolvers == ["192.168.1.1", "8.8.8.8", "2001:db8::1"]
    assert dns.search_domains == ["home.arpa", "example.com"]


def test_parse_firewall_state_enabled() -> None:
    text = (FIXTURES / "socketfilterfw_output.txt").read_text()
    config = parse_firewall_state(text)
    assert config.enabled is True
    assert config.mode == "block-all"


def test_split_host_port_variants() -> None:
    assert _split_host_port("192.168.1.5:54321") == ("192.168.1.5", 54321)
    assert _split_host_port("*:54321") == (None, 54321)
    assert _split_host_port("[::1]:5353") == ("::1", 5353)
    assert _split_host_port("") == (None, None)
    assert _split_host_port("*") == (None, None)


# --------------------------------------------------------------------------- collect_sockets with mocked executor


def test_collect_sockets_success_parses_records() -> None:
    text = (FIXTURES / "lsof_mixed.txt").read_text()
    result = SubprocessResult(
        command=["/usr/sbin/lsof", "-i", "-n", "-P"],
        exit_code=0,
        stdout=text,
        stderr="",
        timed_out=False,
        output_truncated=False,
        duration_seconds=0.1,
    )
    records, tools, errors = _run(collect_sockets(executor=_fake_executor(result)))
    assert "lsof" in tools
    assert errors == []
    assert len(records) == 7
    assert records[0].process_name == "Safari"


def test_collect_sockets_failure_records_error_not_raise() -> None:
    result = SubprocessResult(
        command=["/usr/sbin/lsof", "-i", "-n", "-P"],
        exit_code=None,
        stdout="",
        stderr="executable not found in PATH: /usr/sbin/lsof",
        timed_out=False,
        output_truncated=False,
        duration_seconds=0.1,
        error="executable not found in PATH: /usr/sbin/lsof",
    )
    records, tools, errors = _run(collect_sockets(executor=_fake_executor(result)))
    assert records == []
    assert "lsof" in tools
    assert len(errors) == 1
    assert "lsof socket enumeration failed" in errors[0]


def test_collect_sockets_timeout_records_error() -> None:
    result = SubprocessResult(
        command=["/usr/sbin/lsof", "-i", "-n", "-P"],
        exit_code=None,
        stdout="",
        stderr="",
        timed_out=True,
        output_truncated=False,
        duration_seconds=30.1,
        error="module exceeded timeout of 30s",
    )
    records, _, errors = _run(collect_sockets(executor=_fake_executor(result)))
    assert records == []
    assert len(errors) == 1


# --------------------------------------------------------------------------- collect_network_config with mocked executor


def test_collect_network_config_success() -> None:
    dns_text = (FIXTURES / "scutil_dns.txt").read_text()
    ifconfig_text = (FIXTURES / "ifconfig_output.txt").read_text()
    netstat_text = (FIXTURES / "netstat_routes.txt").read_text()
    fw_text = (FIXTURES / "socketfilterfw_output.txt").read_text()

    sequence = [
        SubprocessResult(
            command=[],
            exit_code=0,
            stdout=dns_text,
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.1,
        ),
        SubprocessResult(
            command=[],
            exit_code=0,
            stdout=ifconfig_text,
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.1,
        ),
        SubprocessResult(
            command=[],
            exit_code=0,
            stdout=netstat_text,
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.1,
        ),
        SubprocessResult(
            command=[],
            exit_code=0,
            stdout=fw_text,
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.1,
        ),
        SubprocessResult(
            command=[],
            exit_code=1,
            stdout="",
            stderr="not found",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.1,
            error="not found",
        ),
        SubprocessResult(
            command=[],
            exit_code=0,
            stdout="",
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.1,
        ),
    ]

    calls = {"n": 0}

    async def _executor(command, *, timeout=30.0, max_output=1_048_576):
        idx = calls["n"]
        calls["n"] += 1
        return sequence[idx % len(sequence)]

    config = _run(collect_network_config(executor=_executor))
    assert config["dns"].resolvers == ["192.168.1.1", "8.8.8.8", "2001:db8::1"]
    assert len(config["interfaces"]) >= 2
    assert any(r.destination == "default" for r in config["routes"])
    assert config["firewall"].enabled is True
    assert len(config["errors"]) >= 1  # networksetup probe failed -> error recorded


def test_proxy_collection_uses_valid_networksetup_commands() -> None:
    """`-getproxies` is not a macOS command; service names must be enumerated."""
    calls: list[list[str]] = []

    def result(stdout: str = "") -> SubprocessResult:
        return SubprocessResult(
            command=[],
            exit_code=0,
            stdout=stdout,
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.1,
        )

    async def executor(command, *, timeout=30.0, max_output=1_048_576):
        calls.append(list(command))
        if command[-1] == "-listallnetworkservices":
            return result("Wi-Fi\nThunderbolt Bridge\n")
        if "-getwebproxy" in command:
            return result("Enabled: Yes\nServer: proxy.example\nPort: 8080\n")
        if "-getsecurewebproxy" in command:
            return result("Enabled: No\n")
        if "-rn" in command:
            return result("Routing tables\n")
        return result()

    config = _run(collect_network_config(executor=executor))
    assert ["/usr/sbin/networksetup", "-listallnetworkservices"] in calls
    assert ["/usr/sbin/networksetup", "-getwebproxy", "Wi-Fi"] in calls
    assert not any("-getproxies" in call for call in calls)
    assert "/usr/sbin/netstat" in [call[0] for call in calls if call]
    assert config["proxies"][0].http_proxy == "proxy.example:8080"
    assert config["errors"] == []


def test_collect_network_config_missing_tool_partial_gap() -> None:
    result = SubprocessResult(
        command=[],
        exit_code=None,
        stdout="",
        stderr="",
        timed_out=False,
        output_truncated=False,
        duration_seconds=0.1,
        error="executable not found: /usr/sbin/scutil",
    )

    async def _executor(command, *, timeout=30.0, max_output=1_048_576):
        return result

    config = _run(collect_network_config(executor=_executor))
    assert config["dns"].resolvers == []
    assert "dns_resolvers" in config["gaps"]
    assert len(config["errors"]) >= 1


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
