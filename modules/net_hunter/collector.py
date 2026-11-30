"""Read-only network collectors for NetHunter.

Collects a *snapshot* of network state: socket enumeration, listening ports,
DNS configuration, routing table, interfaces, proxy, VPN and firewall
configuration. Never performs packet capture, continuous surveillance, or any
system modification. Every subprocess call uses argument arrays only via the
shared :func:`core.execution.subprocess_runner.run_command` (timeouts, output
caps, secret redaction, no shell=True).
"""

from __future__ import annotations

import re
from typing import Any

from core.execution.subprocess_runner import SubprocessResult, run_command

from .models import (
    DnsConfig,
    FirewallConfig,
    NetHunterOutcome,
    NetworkInterface,
    ProxyConfig,
    RouteEntry,
    SocketRecord,
    VpnConfig,
)

_LSOF = "/usr/sbin/lsof"
_NETSTAT = "/usr/sbin/netstat"
_IFCONFIG = "/sbin/ifconfig"
_SCUTIL = "/usr/sbin/scutil"
_ROUTE = "/sbin/route"
_NETWORKSETUP = "/usr/sbin/networksetup"
_SYSTEM_PROFILER = "/usr/sbin/system_profiler"
_SOCKETFILTERFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"

_LOCALHOST_ADDRESSES = {"127.0.0.1", "::1", "0.0.0.0", "::"}


# --------------------------------------------------------------------------- pure parsers (testable)


def _is_localhost(address: str | None) -> bool:
    return address in _LOCALHOST_ADDRESSES if address else False


def parse_lsof_output(text: str) -> list[SocketRecord]:
    """Parse ``lsof -i -n -P`` output into :class:`SocketRecord` objects.

    Pure function: feed it synthetic ``lsof`` output in tests. No dependence on
    the developer's live Mac.
    """
    records: list[SocketRecord] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("COMMAND"):
            continue
        parts = line.split(None, 8)
        if len(parts) < 9:
            continue
        command, pid, _user, _fd, ftype, _device, _size_off, node, name = parts
        if "IPv4" not in ftype and "IPv6" not in ftype:
            continue
        # Real lsof -i -n -P layout: COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME.
        # NODE holds the protocol (TCP/UDP); NAME holds "local->remote (STATE)".
        protocol: str | None = None
        node_upper = node.upper()
        if node_upper == "TCP":
            protocol = "tcp"
        elif node_upper == "UDP":
            protocol = "udp"
        else:
            # Fall back to checking NAME in case of unusual formatting.
            if name.upper().startswith("TCP "):
                protocol = "tcp"
            elif name.upper().startswith("UDP "):
                protocol = "udp"
            else:
                continue
        rest = name
        state: str | None = None
        state_match = re.search(r"\(([A-Z][A-Z0-9_-]*)\)\s*$", rest)
        if state_match:
            state = state_match.group(1)
            rest = rest[: state_match.start()].strip()
        # Split local->remote. A bare local part means a listener.
        if "->" in rest:
            local_part, remote_part = rest.split("->", 1)
        else:
            local_part, remote_part = rest, ""
        local_address, local_port = _split_host_port(local_part)
        remote_address, remote_port = (
            _split_host_port(remote_part) if remote_part else (None, None)
        )
        try:
            pid_int = int(pid)
        except (TypeError, ValueError):
            pid_int = None
        records.append(
            SocketRecord(
                protocol=protocol,
                local_address=local_address,
                local_port=local_port,
                remote_address=remote_address,
                remote_port=remote_port,
                state=state,
                pid=pid_int,
                process_name=command,
                process_path=None,  # resolved separately when possible
                uid=None,
            )
        )
    return records


def _split_host_port(host_port: str) -> tuple[str | None, int | None]:
    """Split ``host:port`` (or ``host``) into address and port."""
    if not host_port or host_port == "*":
        return None, None
    # Handle IPv6 like [::1]:53 or ::1.53 (lsof style).
    if host_port.startswith("["):
        end = host_port.find("]")
        if end == -1:
            return host_port, None
        address = host_port[1:end]
        remainder = host_port[end + 1 :]
        port = _parse_port(remainder.lstrip(":"))
        return address, port
    if ":" in host_port:
        address, _, port_str = host_port.rpartition(":")
        if address == "*":
            address = None
        return address, _parse_port(port_str)
    if host_port == "*":
        return None, None
    return host_port, None


def _parse_port(value: str) -> int | None:
    try:
        port = int(value)
        if 0 <= port <= 65535:
            return port
    except (TypeError, ValueError):
        pass
    return None


def parse_netstat_routes(text: str) -> list[RouteEntry]:
    """Parse ``netstat -rn`` output into route entries. Pure function."""
    routes: list[RouteEntry] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("Destination", "Routing")):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        destination = parts[0]
        # netstat -rn columns: Destination Gateway Flags Refs Use Netif Expire
        gateway = parts[1] if len(parts) > 1 else None
        flags = parts[2] if len(parts) > 2 else None
        interface = None
        for idx in range(3, len(parts)):
            candidate = parts[idx]
            if candidate.startswith(("en", "awdl", "bridge", "lo", "p2p", "utun")):
                interface = candidate
                break
        routes.append(
            RouteEntry(
                destination=destination,
                gateway=gateway if gateway and gateway not in ("-", "*") else None,
                interface=interface,
                flags=flags if flags and flags not in ("-", "*") else None,
            )
        )
    return routes


def parse_ifconfig_interfaces(text: str) -> list[NetworkInterface]:
    """Parse ``ifconfig -a`` output into interfaces. Pure function."""
    interfaces: list[NetworkInterface] = []
    current: NetworkInterface | None = None
    for line in text.splitlines():
        if not line:
            continue
        # Interface header lines start at column 0, e.g. "en0: flags=..."
        if not line.startswith((" ", "\t")):
            name = line.split(":")[0].strip()
            status = "inactive"
            if "flags=" in line:
                flag_section = line.split("flags=")[1]
                if (
                    "UP" in flag_section.split()[0] if flag_section.split() else ""
                ) or "RUNNING" in flag_section:
                    status = "active"
                else:
                    status = "active" if "UP" in line else "inactive"
            current = NetworkInterface(name=name, status=status)
            interfaces.append(current)
            continue
        # Detail lines: inet, ether, etc.
        if current is None:
            continue
        trimmed = line.strip()
        if trimmed.startswith("inet "):
            parts = trimmed.split()
            if len(parts) >= 2:
                current.ip_address = parts[1]
        elif trimmed.startswith("ether "):
            parts = trimmed.split()
            if len(parts) >= 2:
                current.mac_address = parts[1]
    return interfaces


def parse_scutil_dns(text: str) -> DnsConfig:
    """Parse ``scutil --dns`` output. Pure function."""
    resolvers: list[str] = []
    search_domains: list[str] = []
    for line in text.splitlines():
        trimmed = line.strip()
        if trimmed.startswith("nameserver["):
            # "nameserver[0] : 192.168.1.1"
            value = trimmed.split(":", 1)[1].strip() if ":" in trimmed else ""
            if value:
                resolvers.append(value)
        elif trimmed.startswith("search domain["):
            value = trimmed.split(":", 1)[1].strip() if ":" in trimmed else ""
            if value:
                search_domains.append(value)
    return DnsConfig(resolvers=resolvers, search_domains=search_domains)


def parse_firewall_state(text: str) -> FirewallConfig:
    """Parse ``socketfilterfw --getglobalstate`` output. Pure function."""
    config = FirewallConfig()
    text_lower = text.lower()
    if "enabled" in text_lower and "disabled" not in text_lower:
        config.enabled = True
    elif "disabled" in text_lower:
        config.enabled = False
    if "stealth" in text_lower:
        config.mode = "stealth"
    elif "block" in text_lower or "disallow" in text_lower:
        config.mode = "block-all"
    elif "allow" in text_lower:
        config.mode = "allow-all"
    return config


# --------------------------------------------------------------------------- collection


async def _run(cmd: list[str], *, timeout: float = 30.0) -> SubprocessResult:
    return await run_command(cmd, timeout=timeout)


async def collect_sockets(
    executor=run_command,
) -> tuple[list[SocketRecord], list[str], list[str]]:
    """Enumerate TCP/UDP sockets with connection-to-process attribution.

    Returns ``(records, tools_used, errors)``. Uses ``lsof -i -n -P`` as the
    primary source because it binds sockets to PID and process name.
    """
    records: list[SocketRecord] = []
    tools_used: list[str] = []
    errors: list[str] = []

    result: SubprocessResult = await executor(
        [_LSOF, "-i", "-n", "-P"], timeout=30.0, max_output=2_000_000
    )
    tools_used.append("lsof")
    if result.succeeded:
        records.extend(parse_lsof_output(result.stdout))
    else:
        errors.append(
            f"lsof socket enumeration failed: {result.error or result.stderr}"
        )

    return records, tools_used, errors


async def collect_network_config(executor=run_command) -> dict[str, Any]:
    """Collect DNS, routes, interfaces, proxy, VPN, firewall configuration.

    Each sub-collection is independent: a failure in one does not abort the
    others; failures are recorded as gaps/errors so the module can report
    PARTIAL instead of silent success.
    """
    tools_used: list[str] = []
    errors: list[str] = []
    gaps: list[str] = []

    # DNS via scutil.
    dns = DnsConfig()
    result = await executor([_SCUTIL, "--dns"], timeout=20.0)
    tools_used.append("scutil")
    if result.succeeded:
        dns = parse_scutil_dns(result.stdout)
    else:
        errors.append(f"DNS configuration unavailable: {result.error or result.stderr}")
        gaps.append("dns_resolvers")

    # Interfaces via ifconfig.
    interfaces: list[NetworkInterface] = []
    result = await executor([_IFCONFIG, "-a"], timeout=20.0)
    tools_used.append("ifconfig")
    if result.succeeded:
        interfaces = parse_ifconfig_interfaces(result.stdout)
    else:
        errors.append(f"interface enumeration failed: {result.error or result.stderr}")
        gaps.append("network_interfaces")

    # Routes via netstat -rn.
    routes: list[RouteEntry] = []
    result = await executor([_NETSTAT, "-rn"], timeout=20.0)
    tools_used.append("netstat")
    if result.succeeded:
        routes = parse_netstat_routes(result.stdout)
    else:
        errors.append(f"routing table unavailable: {result.error or result.stderr}")
        gaps.append("routing_table")

    # Firewall state.
    firewall = FirewallConfig()
    result = await executor([_SOCKETFILTERFW, "--getglobalstate"], timeout=15.0)
    tools_used.append("socketfilterfw")
    if result.succeeded:
        firewall = parse_firewall_state(result.stdout)
    else:
        # Firewall tool often needs root; report as gap, not failure.
        errors.append(f"firewall state unavailable: {result.error or result.stderr}")
        gaps.append("firewall_configuration")

    # Proxies via networksetup. `networksetup -getproxies` is not a valid
    # command on macOS; services must be read from -listallnetworkservices and
    # probed with -getwebproxy / -getsecurewebproxy (interface names like en0
    # are not network service names). Best-effort: failures are recorded, not
    # allowed to abort the rest of collection.
    proxies: list[ProxyConfig] = []
    service_result = await executor(
        [_NETWORKSETUP, "-listallnetworkservices"], timeout=15.0
    )
    tools_used.append("networksetup")
    if not service_result.succeeded:
        detail = (
            service_result.error
            or service_result.stderr.strip()
            or f"exit {service_result.exit_code}"
        )
        errors.append(f"network service enumeration unavailable: {detail}")
    else:
        service_names = [
            line.strip().lstrip("* ").strip()
            for line in service_result.stdout.splitlines()
            if line.strip() and "denotes that" not in line
        ]
        for service in service_names[:3]:  # cap to avoid excessive probing
            web = await executor(
                [_NETWORKSETUP, "-getwebproxy", service], timeout=15.0
            )
            secure = await executor(
                [_NETWORKSETUP, "-getsecurewebproxy", service], timeout=15.0
            )
            details = [
                r.error or r.stderr.strip() or f"exit {r.exit_code}"
                for r in (web, secure)
                if not r.succeeded
            ]
            if details:
                errors.append(f"proxy config for {service} unavailable: {'; '.join(details)}")
            proxies.append(
                ProxyConfig(
                    service=service,
                    enabled=any(
                        "Enabled: Yes" in r.stdout for r in (web, secure)
                    ),
                    http_proxy=_extract_proxy_endpoint(web.stdout),
                    https_proxy=_extract_proxy_endpoint(secure.stdout),
                )
            )

    # VPN / network hardware via system_profiler (best-effort).
    vpns: list[VpnConfig] = []
    result = await executor([_SYSTEM_PROFILER, "SPNetworkDataType"], timeout=20.0)
    tools_used.append("system_profiler")
    if result.succeeded:
        vpns = _extract_vpns(result.stdout)
    else:
        errors.append(
            f"network hardware inventory unavailable: {result.error or result.stderr}"
        )
        gaps.append("vpn_inventory")

    return {
        "dns": dns,
        "interfaces": interfaces,
        "routes": routes,
        "firewall": firewall,
        "proxies": proxies,
        "vpns": vpns,
        "tools_used": tools_used,
        "errors": errors,
        "gaps": gaps,
    }


def _extract_proxy_endpoint(text: str) -> str | None:
    """Return ``host:port`` from ``networksetup -getwebproxy`` output."""
    server = port = None
    for line in text.splitlines():
        if line.startswith("Server:"):
            server = line.split(":", 1)[1].strip() or None
        elif line.startswith("Port:"):
            port = line.split(":", 1)[1].strip() or None
    if not server:
        return None
    return f"{server}:{port}" if port else server


def _extract_vpns(text: str) -> list[VpnConfig]:
    """Best-effort VPN extraction from system_profiler SPNetworkDataType output."""
    vpns: list[VpnConfig] = []
    # Very lightweight heuristic: look for VPN-ish service names.
    for line in text.splitlines():
        trimmed = line.strip()
        if "VPN" in trimmed.upper() or "IKEv2" in trimmed or "PPP" in trimmed:
            vpns.append(VpnConfig(name=trimmed[:80], connected=True))
    return vpns


async def collect_all(executor=run_command) -> NetHunterOutcome:
    """Run all NetHunter collections and return a unified outcome."""
    sockets, socket_tools, socket_errors = await collect_sockets(executor)
    config = await collect_network_config(executor)

    outcome = NetHunterOutcome(
        sockets=sockets,
        interfaces=config["interfaces"],
        dns=config["dns"],
        routes=config["routes"],
        proxies=config["proxies"],
        vpns=config["vpns"],
        firewall=config["firewall"],
        gaps=config["gaps"],
        errors=list(socket_errors) + list(config["errors"]),
        tools_used=list(socket_tools) + list(config["tools_used"]),
    )
    return outcome
