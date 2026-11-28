# Network Extension — Feasibility Note

**Track:** agent-09 (Native macOS Engineering)
**Task:** T-09-07
**Product:** MacSOC — docs/First.md §8.4, §13 (Agent 9)
**Status:** Feasibility research only — no product code
**See also:** `native/docs/01-native-architecture.md` (signing/packaging/approval model shared with Endpoint Security)

---

## 1. Purpose

This note evaluates whether MacSOC should add continuous network inspection via Apple's Network Extension framework, and what exactly can be measured with it. It is a feasibility document for Phase 4 (native track). **No product network filter code is written as part of this task.**

The Network Extension track is independent of the Python-only MVP and must never block it (agent-09 plan §3).

---

## 2. What telemetry is available (by extension type)

Network Extension is not a single API; the telemetry depends on the extension type:

| Extension type | Entitlement | Telemetry available | Notes |
|---|---|---|---|
| Packet filter | `com.apple.developer.networking.packet-filter` | Per-flow stats: bytes/packets, local/remote addresses, ports, protocol, process identity (via `NEFilterFlow`), TCP/UDP | Closest to "continuous network observation"; flow-level, not packet payload by default |
| DNS proxy | `com.apple.developer.networking.dns-proxy` | DNS queries/responses observed by the proxy | Requires configuring the system to use the proxy; app-level |
| Content filter | `com.apple.developer.networking.content-filter` | Web traffic filtering signals (Safari/system WebKit) | Limited to browser/web traffic; supervised/MDM typically |
| VPN (app proxy / packet tunnel) | `com.apple.developer.networking.networkextension` (+ VPN types) | Tunneled traffic stats | User initiates VPN; not passive observation |

No NE type gives packet-level capture or full DNS visibility without the user routing traffic through the extension. All NE telemetry is **flow/app-level, flow-based, or query-based** — not a replacement for packet capture (tcpdump/tshark remain the packet-level tools).

---

## 3. Required entitlements

All require dedicated entitlements, code signing, notarization (for distribution outside the App Store), and explicit user or MDM approval before loading:

- `com.apple.developer.networking.networkextension` — base entitlement for any NE type
- `com.apple.developer.networking.packet-filter` — packet filter flows
- `com.apple.developer.networking.dns-proxy` — DNS proxy
- `com.apple.developer.networking.content-filter` — content filter

The signing/packaging/approval model is shared with Endpoint Security (`native/docs/01-native-architecture.md` §3-4): Developer ID, notarization, `SMAppService` staging/activation, user approval in System Settings → Privacy & Security (or MDM pre-approval), **no silent installation**.

---

## 4. Installation workflow (feasibility outline)

1. Build a host app containing the Network Extension, signed+notarized with the above entitlements.
2. User opts in to "continuous network observation" (off by default).
3. `SMAppService.stageAndRegister` → macOS approval dialog → user approves in System Settings → extension loads.
4. Extension delivers flow/DNS events to the host app; host app forwards framed events to the Python platform (same transport pattern as T-09-03).
5. On decline/revocation: degrade to snapshot-based NetHunter, report `collection_gap`.

Uninstall: `SMAppService.unregister` + remove app; restores previous state. No kernel state (NE runs in user space) → no destabilization risk (kernel panics impossible).

---

## 5. Performance impact (feasibility expectations, to be measured on real hardware)

- Packet filter: per-flow callbacks on every new flow; CPU scales with flow rate; batching/interval aggregation recommended to bound overhead.
- DNS proxy: only queries routed through the proxy; overhead proportional to DNS volume.
- Memory: bounded by flow table size; eviction policy required.
- All measurements must be recorded on real hardware (Apple Silicon + Intel) before any product decision — see T-09-04's measurement approach.

No numbers are claimed in this note; they must be measured.

---

## 6. Explicit non-goals for this phase

- **No product network filter code.** The snapshot-based NetHunter module (agent-04) must not include a Network Extension or any packet-filter logic (docs/First.md §8.4): "Do not build a network filter into the snapshot-based NetHunter module."
- NetHunter remains snapshot-based socket enumeration (`sockctl`/`getifaddrs`-style snapshots via Python, argument arrays, timeouts — core/shared rules). It must not claim packet-level or DNS visibility.
- No automatic connection blocking, allow/deny policies, or firewall management — observation only, consistent with the agent-09 notification-only rule.
- No remote/cloud centralization of network telemetry.

---

## 7. Decision gate

Before any Network Extension product work (a future phase, not this one), the following must be demonstrated on real hardware:

1. Exact telemetry available per extension type (flow records, fields, process attribution reliability).
2. Required entitlements and approval workflow validated on a clean macOS install.
3. Measured CPU/RAM/energy impact under representative flow rates.
4. Failure/degradation behavior (extension crash, revoked approval) does not destabilize the host and MacSOC degrades to snapshot collection.

Until then: **do not build a network filter into NetHunter.**

---

## 8. Acceptance (T-09-07)

- [x] Document lists exact telemetry per Network Extension type.
- [x] Document lists required entitlements and the install/approval workflow.
- [x] Document states performance impact must be measured (no numbers claimed).
- [x] Document explicitly prohibits building a network filter into snapshot NetHunter this phase.
- [x] No product network filter code written.
