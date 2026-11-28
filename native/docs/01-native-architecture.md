# Native macOS Engineering — Phase 0 Design

**Track:** agent-09 (Native macOS Engineering)
**Task:** T-09-01 — Native project scaffold & signing/entitlement design
**Status:** DONE (written design only — no product code)
**Product:** MacSOC — docs/First.md §8, §13 (Agent 9), §15 (Agent 9), §16
**See also:** docs/First.md §8.3 (Endpoint Security), §8.4 (Network Extension), §11 (Permission model, Level 3)

---

## 1. Purpose and constraints

This document records the Phase 0 feasibility and packaging design for the native macOS track. It is a **research document only**: no product code is required or written for this task.

Constraints that shape every decision below (docs/First.md + agent-09 plan §3):

- The native track is a **separate engineering track** and must never block the Python-only MVP.
- Endpoint Security work is **notification-only**: observation events only, no blocking, no authorization decisions, no automatic remediation.
- **No silent extension installation**: explicit user or MDM approval is required before any system extension is loaded.
- **Extension failure must not destabilize macOS**: system extensions run in user space; a crash degrades to snapshot collection, never a kernel panic.
- Do not claim complete visibility from any single API.

---

## 2. Swift package layout

All native code lives under `native/`, owned exclusively by agent-09. Three Swift packages, each buildable and testable independently with `swift test --package-path native/<name>`:

| Package | Path | Purpose |
|---|---|---|
| `EndpointSecurityCollector` | `native/endpoint_security/` | Notification-only Endpoint Security event collection, normalization to the shared `Event` contract, local framed transport to Python, bounded buffer with backpressure |
| `OSLogBridge` | `native/oslog_bridge/` | OSLogStore-based unified log collection prototype |
| `NetworkExtension` | `native/network_extension/` | Feasibility skeleton only — no product filter code in this phase |

Package skeleton (Phase 0 layout, implemented on demand by later tasks):

```
native/<package>/
├── Package.swift
├── Sources/
│   └── <Product>/
│       ├── <collector>.swift
│       ├── <normalizer>.swift
│       ├── <transport>.swift      (endpoint_security only)
│       └── <buffer>.swift         (endpoint_security only)
├── Tests/
│   └── <Product>Tests/
│       └── <test>.swift
└── docs/
    └── (task-specific notes/benchmarks)
```

Python-side adapter code lives alongside the Swift package under `native/<package>/Python/` and `native/<package>/tests/` (Python tests only, exercised with `python -m pytest ... -q`, never `swift test`).

No native code imports or edits `core/contracts/**`, `schemas/**`, or any Python module owned by another agent. Swift code mirrors the shared `Event` contract shape read-only; Python tests import `core.contracts.models.Event` read-only to prove alignment.

---

## 3. Endpoint Security — entitlements and signing

### 3.1 Required entitlement

Endpoint Security requires the dedicated entitlement:

```
com.apple.developer.endpoint-security.client
```

This entitlement permits **observation only** (notification stream). Apple's Endpoint Security API distinguishes:

- **Notification/observation clients** (`ES_CLIENT_FLAG_NONE`): consume security events, cannot modify decisions. This is the mode MacSOC uses.
- **Authorization/decision clients**: require separate entitlement and App Store review; **not used** in this phase.

No blocking or authorization APIs (`es_respond_auth`, `es_respond_decision` family) are referenced anywhere in the MacSOC native code.

### 3.2 Signing identity

- Code signed with an **Apple Developer ID** certificate (Developer ID Application for the host app; the system extension is signed as part of the app bundle/distribution).
- Distribution outside the App Store requires **notarization** of the app bundle containing the system extension.
- The entitlement is embedded in the signed code signature of the host process that instantiates the ES client; the system extension itself carries the same entitlement in its `Info.plist`/`Entitlements.plist`.
- No provisioning profile is required for system extensions, but the app must be signed and notarized before the extension can be activated on a user's Mac.

### 3.3 System-extension packaging (Endpoint Security)

Endpoint Security is delivered as a **system extension (DEXT)**, not a kernel extension:

- Host app bundle contains the system extension at `Contents/Library/SystemExtensions/<Extension>.appex`.
- The app declares the system extension in `NSPrincipalClass`/`NSExtension` attributes and the `SMAppService` management API (macOS 11+) is used to stage and activate the extension.
- Activation requires explicit user approval in **System Settings → Privacy & Security → Profiles/Extensions** (or MDM approval for managed devices). MacSOC never installs or activates silently.
- `com.apple.developer.endpoint-security.client` must be present; without it, `es_new_client` fails and the module reports `PARTIAL` with a `collection_gap` — never silent failure.

### 3.4 Approval workflow (user-facing)

1. User installs the signed, notarized MacSOC app bundle.
2. MacSOC offers "Enable Endpoint Security monitoring" — **opt-in only**, never on by default.
3. `SMAppService.StageAndRegister` is called; macOS presents the system extension approval dialog.
4. User approves in System Settings; the extension activates and the ES notification stream begins.
5. If the user declines or revokes approval, MacSOC continues in snapshot-only mode and reports the collection gap.
6. Uninstall: unload the system extension via `SMAppService.unregister`, then remove the app bundle; previous system state is restored (no kernel extensions to unload, no daemon left running).

---

## 4. Network Extension — entitlements (feasibility only)

Network Extension is a **separate feasibility effort** this phase. Required entitlements (read-only research, not implemented):

| Capability | Entitlement | Example use |
|---|---|---|
| Network Extension general | `com.apple.developer.networking.networkextension` | Any NE type |
| Packet filter | `com.apple.developer.networking.packet-filter` | Flow inspection |
| DNS proxy | `com.apple.developer.networking.dns-proxy` | DNS telemetry |
| Content filter | `com.apple.developer.networking.content-filter` | Content filtering |

Like Endpoint Security, a Network Extension requires explicit user or MDM approval, signed+notarized distribution, and runs in user space. **No product network filter code is written in this phase** — see `native/docs/network-extension-feasibility.md` (T-09-07). The snapshot-based NetHunter module must not include a network filter (docs/First.md §8.4).

---

## 5. Failure recovery outline

- System extensions run in user space; a crash is handled by the system, not a kernel panic.
- The ES client connection is supervised: on `ES_CLIENT_ERROR` or stream loss, the client reconnects with exponential backoff; the bounded buffer (T-09-04) holds events during reconnect; dropped events are counted and reported as event-loss observations.
- If the extension is unavailable (not approved, revoked, or missing entitlement), collection degrades gracefully to Python-side snapshot collection and reports `PARTIAL` with `collection_gap` (`resource: "endpoint_security", reason: "system extension not approved", required_permission: "Endpoint Security entitlement + user approval"`).
- No automatic re-installation or silent re-approval is ever attempted.

---

## 6. Acceptance (T-09-01)

- [x] Written doc describing Swift package layout for the three native packages.
- [x] Written doc stating Endpoint Security requires the `com.apple.developer.endpoint-security.client` entitlement on a properly signed system extension.
- [x] Written doc stating Network Extension carries its own entitlements and is feasibility-only this phase.
- [x] Signing identity, system-extension packaging, user/MDM approval workflow, and failure recovery described.
- [x] No product code written (Phase 0 is documentation only).
