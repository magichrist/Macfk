"""Domain models for NetHunter.

Only domain objects are defined here. Findings, observations, events, evidence
and collection gaps use the shared contracts from ``core.contracts``.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class SocketRecord(BaseModel):
    """One parsed network socket / connection record."""

    protocol: str = Field(..., description="tcp or udp")
    local_address: str | None = Field(
        None, description="Local IP address (None for wildcard listeners)"
    )
    local_port: int | None = Field(
        None, description="Local port number (None when not parseable)"
    )
    remote_address: str | None = Field(
        None, description="Remote IP address (empty for listeners)"
    )
    remote_port: int | None = Field(None, description="Remote port number")
    state: str | None = Field(
        None, description="Connection state, e.g. ESTABLISHED, LISTEN"
    )
    pid: int | None = Field(None, description="Owning process PID")
    process_name: str | None = Field(None, description="Owning process name")
    process_path: str | None = Field(None, description="Owning process executable path")
    uid: int | None = Field(None, description="Owning process UID")


class NetworkInterface(BaseModel):
    """One network interface."""

    name: str
    status: str = Field(..., description="active or inactive")
    ip_address: str | None = None
    mac_address: str | None = None
    interface_type: str | None = Field(None, description="e.g. en0, en1, awdl0")


class DnsConfig(BaseModel):
    """DNS resolver configuration."""

    resolvers: list[str] = Field(default_factory=list)
    search_domains: list[str] = Field(default_factory=list)


class RouteEntry(BaseModel):
    """One routing table entry."""

    destination: str
    gateway: str | None = None
    interface: str | None = None
    flags: str | None = None


class ProxyConfig(BaseModel):
    """Proxy configuration for one network service."""

    service: str
    enabled: bool = False
    http_proxy: str | None = None
    https_proxy: str | None = None


class VpnConfig(BaseModel):
    """VPN configuration inventory entry."""

    name: str | None = None
    vpn_type: str | None = Field(None, description="e.g. IKEv2, L2TP, Cisco")
    connected: bool = False


class FirewallConfig(BaseModel):
    """Application firewall configuration."""

    enabled: bool | None = None
    mode: str | None = Field(None, description="e.g. allow-all, block-all, stealth")
    logging_enabled: bool | None = None


class NetHunterOutcome(BaseModel):
    """Result of a NetHunter collection run."""

    sockets: list[SocketRecord] = Field(default_factory=list)
    interfaces: list[NetworkInterface] = Field(default_factory=list)
    dns: DnsConfig = Field(default_factory=DnsConfig)
    routes: list[RouteEntry] = Field(default_factory=list)
    proxies: list[ProxyConfig] = Field(default_factory=list)
    vpns: list[VpnConfig] = Field(default_factory=list)
    firewall: FirewallConfig = Field(default_factory=FirewallConfig)
    gaps: list = Field(default_factory=list)  # core.contracts.CollectionGap items
    errors: list[str] = Field(default_factory=list)
    tools_used: list[str] = Field(default_factory=list)
