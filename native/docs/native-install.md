# MacSOC Native Components — Installation, Approval, and Rollback

**Track:** agent-09 (Native macOS Engineering)
**Task:** T-09-05
**Product:** MacSOC — docs/First.md §8.3, §8.4, §11 (Permission Level 3)
**Owner:** agent-09 (these docs); master installation doc (`docs/installation/`) is **agent-10's** — see request below.

---

## 1. Scope and opt-in model

Native components (Endpoint Security system extension, OSLog bridge) are **optional, opt-in, and separate from the Python-only MVP**. The MVP works without them using snapshot-based collection. Nothing is installed or activated silently: every native component requires explicit user approval (or MDM pre-approval on managed devices) before it is loaded.

---

## 2. Prerequisites

Before installing any native component:

1. **Signed and notarized distribution.** The MacSOC app bundle containing the system extension must be code-signed with an Apple Developer ID certificate and notarized for distribution outside the App Store.
2. **Entitlement.** The `com.apple.developer.endpoint-security.client` entitlement must be embedded in the code signature of the process that opens the Endpoint Security client.
3. **Root + Full Disk Access.** Opening an Endpoint Security client additionally requires the process to run as root and hold Full Disk Access approval (TCC); `es_new_client` returns `ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED` / `ERR_NOT_PERMITTED` otherwise.

---

## 3. Installation

The Endpoint Security collector ships as a **system extension (DEXT)** inside the MacSOC app bundle:

```
MacSOC.app/
  Contents/
    Library/
      SystemExtensions/
        MacSOCEndpointSecurity.appex
    Info.plist        (declares the system extension + entitlement)
    Entitlements.plist  (com.apple.developer.endpoint-security.client)
```

Installation steps:

1. Copy the signed, notarized `MacSOC.app` to `/Applications` (or a managed location via MDM).
2. The user (or MDM) explicitly approves the system extension — see §4.
3. MacSOC offers "Enable Endpoint Security monitoring" — **off by default**. When the user enables it, MacSOC calls `SMAppService.stageAndRegister` to stage and activate the extension.
4. On approval, the Endpoint Security notification stream starts; events are delivered locally to the Python platform over the framed Unix-socket transport (T-09-03).
5. If approval is denied or revoked, MacSOC continues in snapshot-only mode and reports a `collection_gap` (`resource: "endpoint_security"`); it never fails silently and never installs anything without approval.

---

## 4. System Extension approval workflow

macOS requires explicit approval before a system extension activates:

**User-approved (default):**
1. `SMAppService.stageAndRegister(...)` is called by MacSOC.
2. macOS presents an approval prompt; the user completes it in **System Settings → Privacy & Security → System Extensions** (or Profiles).
3. Only after approval does the extension load and the Endpoint Security stream begin.

**MDM-pre-approved (managed devices):**
- An MDM solution can pre-approve the system extension by team ID/bundle ID, skipping the user prompt. MacSOC still never installs silently; MDM enrollment is itself an explicit organizational choice.

**No silent installation, ever.** MacSOC contains no logic to download, stage, or activate a system extension without the user/MDM approval step above.

---

## 5. Upgrade and rollback

**Upgrade:**
1. Replace `MacSOC.app` with the new signed, notarized version.
2. Reactivate the system extension via `SMAppService` if the bundle identifier or version changed (macOS may require re-approval for a new extension version).
3. The bounded event buffer (T-09-04) drains during restart; any events lost during the upgrade window are counted in `droppedTotal` and surfaced as event-loss observations.

**Rollback:**
1. Restore the previous signed `MacSOC.app` bundle.
2. Deactivate the current extension (`SMAppService.unregister`) and re-register the previous one if its approval is still valid; otherwise the user/MDM re-approves.
3. Event loss during rollback is counted and reported; no kernel state is modified (system extensions run in user space), so rollback cannot leave the system in an inconsistent kernel state.

---

## 6. Uninstall (restores previous state)

1. Unload the system extension: `SMAppService.unregister(...)`.
2. Remove `MacSOC.app`.
3. Delete MacSOC's local application support data (database, evidence, logs) only if the user requests full removal; otherwise retain for audit continuity.
4. No kernel extensions are involved, so nothing needs to be unloaded from the kernel; the system returns to its pre-MacSOC-native state. Snapshot-based collection (Python-only MVP) continues to work without the native components.

---

## 7. Failure behavior

- **Extension crash:** system extensions run in user space; a crash is handled by macOS and does not panic the system. The client connection is supervised and reconnects with exponential backoff; the bounded buffer holds events during reconnect; drops are counted and reported.
- **Approval revoked / entitlement missing:** `es_new_client` fails; MacSOC degrades to snapshot collection, reports `PARTIAL` with a `collection_gap`, and never blocks or alters any system behavior.
- **Unload failure:** uninstall proceeds with best-effort unload and reports the failure; it never leaves the extension in a half-activated state that destabilizes macOS.

---

## 8. Request to agent-10 (QA and Security Engineering)

`docs/installation/` (the master installation documentation for the whole product) is owned by agent-10. Agent-09 requests that agent-10 include the native component installation, approval workflow, and rollback procedures from this doc (`native/docs/native-install.md`) in the master installation doc, and cross-reference it. No agent-09 file is edited by agent-10 as part of this request.
