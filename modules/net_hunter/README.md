# NetHunter — Network Connection and Communication Investigation

Read-only snapshot investigation of macOS network state. NetHunter enumerates
TCP/UDP sockets with connection-to-process attribution, plus DNS resolver,
routing table, network interface, proxy, VPN and application-firewall
configuration.

## Purpose

Investigate what a Mac is (or was, at snapshot time) communicating with over
the network, and which processes own those connections.

## Collection sources (read-only, snapshot)

| Source | Tool | What it captures |
|--------|------|------------------|
| Sockets | `/usr/sbin/lsof -i -n -P` | TCP/UDP sockets, local/remote addresses, ports, state, PID, process name |
| DNS | `/usr/sbin/scutil --dns` | Resolvers and search domains |
| Routes | `/usr/bin/netstat -rn` | Routing table entries |
| Interfaces | `/sbin/ifconfig -a` | Interface names, status, IP and MAC addresses |
| Firewall | `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` | Application firewall enabled state and mode |
| Proxies | `/usr/sbin/networksetup -getproxies <service>` | Per-service HTTP/HTTPS proxy configuration |
| VPN / hardware | `/usr/sbin/system_profiler SPNetworkDataType` | Network hardware and best-effort VPN inventory |

All collection is read-only. No firewall rules are changed, no packets are
captured, and no connections are terminated.

## Important limitation — snapshot, not continuous surveillance

Socket enumeration is a **point-in-time snapshot**. It is **not** continuous
network surveillance, packet capture, or DNS visibility. Do not claim
packet-level or DNS visibility from socket snapshots. Continuous network
inspection requires a separate native monitoring component (e.g. a Network
Extension), which is outside this module's scope.

## Permissions

- Root: optional. Some protected sockets and firewall state require elevated
  access; when unavailable, collection is reported as a gap and the module
  returns `PARTIAL` rather than pretending the system is fully audited.
- Full Disk Access: optional.

## Configuration

See `config.yaml`. Tunable values include destination/port allowlists,
known-good executable baseline, connection-frequency threshold, and whether
(opt-in) external reputation lookups are enabled. External reputation lookups
are opt-in, hash-only by default, and never performed automatically.

## Outputs

- Observations: `socket`, `dns_config`, `route`, `network_interface`,
  `firewall_config`, `proxy_config`, `vpn_config` (shared `Observation` schema)
- Findings: from `rules/network/` (declarative YAML) plus Python cross-checks
  for connection frequency and newly communicating executables
- Evidence references: tool + argument used for each observation

## Sample output

See `sample_output/`. All sample output is synthetic; nothing here depends on
a live Mac.

## Rules

See `rules/network/`. Each rule is versioned declarative YAML with conditions,
severity, confidence, false-positive notes, recommended actions, references,
and a linked regression fixture.