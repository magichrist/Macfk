# Agent 09 — Native macOS Engineering

**Plan status:** DONE
**Agent ID:** `agent-09`
**Phases:** 0 (feasibility only), 4
**Source:** `docs/First.md` §8, §13, §15 (Agent 9), §16

## 0. MANDATORY WORKING RULES (apply to every task)

- **Own your lane.** Only create/modify `native/**`, `integrations/osquery/**`, `integrations/santa/**`, `integrations/objective_see/**`, this file, and `progress/agent-09.json`. Everything else is read-only.
- **Implement → add tests → DONE.** After finishing any unit of work, immediately add focused tests for the code you just wrote. A task is not DONE without its own passing tests.
- **Test code, not plans.** Tests import and exercise implementation code. **Never write a test that reads or validates `.md` plan files, ownership JSON, or progress JSON.**
- **Test only what you wrote.** Run only your own test paths listed in §4. **Never run bare `pytest`** (the whole test suite) — other agents' code is incomplete and their failures are not yours.
- **Mark DONE in files.** Update the `**Plan status:**` header, tick checkboxes to `[x] DONE — <evidence>`, and update `progress/agent-09.json`. Phase files are owned by agent-00 — report DONE in your own files; agent-00 flips the phase.

## Exclusive ownership

`native/**` (including `native/endpoint_security/`, `native/network_extension/`, `native/oslog_bridge/`), `integrations/osquery/**`, `integrations/santa/**`, `integrations/objective_see/**`, this file, `progress/agent-09.json`.

**Read-only:** `core/contracts/**`, `schemas/**`, `docs/First.md`, all Python modules owned by other agents.

## Read-only dependencies

agent-00 T-00-02, T-00-03 (schemas and shared event contract). You are otherwise independent.

---

## 1. Scope

Native Swift components as a **separate engineering track**. This track must never block the Python-only MVP. All Endpoint Security work is **notification-only** — no blocking or authorization decisions in this phase.

## 2. Task checklist

- [x] **T-09-01 Native project scaffold & signing/entitlement design** (Phase 0 research) — DONE — written design doc at `native/docs/01-native-architecture.md` (Swift package layout, `com.apple.developer.endpoint-security.client` entitlement, Developer ID signing + notarization, system-extension packaging, SMAppService user/MDM approval workflow, failure recovery); no product code, as the plan requires.
- [x] **T-09-02 Endpoint Security notification-only collector** — DONE — `swift test --package-path native/endpoint_security` → 8 tests passed (7 EventNormalizerTests + 1 ESClientTests, 0 failures). Synthetic ES events normalize to the shared Event contract shape; client subscribes to NOTIFY event types only and references no es_respond_* API (no blocking/authorization). Code: native/endpoint_security/{Package.swift,Sources/...,Tests/...}.
- [x] **T-09-03 Swift ↔ Python transport** — DONE — `swift test --package-path native/endpoint_security` → 12 tests passed (8 collector + 4 framing, 0 failures); `python -m pytest native/endpoint_security/tests/` → 5 tests passed (0 failures). Length-prefixed JSON framing round-trips, survives fragmentation, rejects oversized frames; Python consumer receives typed events over a Unix socket and validates each against schemas/event.schema.json + core.contracts.Event (read-only import, no shared file edited). Code: EventFraming.swift, Python/event_consumer.py, tests/.
- [x] **T-09-04 Queue pressure, backpressure & resource measurement** — DONE — `swift test --package-path native/endpoint_security` → 16 tests passed (0 failures), including 4 BoundedEventBufferTests (bounded count under burst, drop-oldest, backpressure callback on every drop, reset); benchmark record at `native/endpoint_security/docs/buffer_benchmark.md` (1M-event burst: peak count == capacity, 990,000 drops counted, ~596k events/s). Code: BoundedEventBuffer.swift, tests/, docs/.
- [x] **T-09-05 Install/uninstall, approval docs, rollback** — DONE — docs written at `native/docs/native-install.md` (installation, SMAppService user/MDM approval workflow with no silent install, upgrade/rollback, uninstall restores previous state, failure behavior) plus a request to agent-10 for the master install doc (recorded in progress/agent-09.json requests).
- [x] **T-09-06 OSLog bridge prototype** — DONE — `swift test --package-path native/oslog_bridge` → 12 tests passed (0 failures): normalizer (happy path, private-message redaction, missing-timestamp failure, source stamping), query predicate builder (time range/process/subsystem/category/message-type evaluation against dummy records), collector (unavailable-store reports gap with named required permission; dynamic-OSLogStore call pattern compiles on the macOS 14 deployment target). Code: native/oslog_bridge/{Package.swift,.swift-version,Sources/...,Tests/...}. No dependency on agent-04's LogHunter.
- [x] **T-09-07 Network Extension feasibility note** — DONE — doc at `native/docs/network-extension-feasibility.md` (telemetry per NE type, entitlements, install workflow, performance-measurement plan, explicit prohibition on building a network filter into snapshot NetHunter; no product code). Doc-only per plan acceptance.
- [x] **T-09-08 External tool adapters** — DONE — `python -m pytest integrations/osquery/tests integrations/santa/tests integrations/objective_see/tests -q` → 16 tests passed (0 failures). Each adapter detects installation, verifies version, checks license/output compatibility, degrades gracefully when missing, and never executes unknown binaries (argument arrays only, timeouts, path validation).
- [x] **T-09-09 Flaky-test fix: EventConsumer oversized-frame reconnect race** — DONE — `EventConsumer` used `AF_UNIX listen(1)`; macOS refuses a connect when the accept queue is full, so a second producer connecting right after an oversized frame was rejected with `ConnectionRefusedError`. Fixed deterministically in `Python/event_consumer.py`: `LISTEN_BACKLOG = 128`, `start()` waits for the accept loop to become live, and oversized frames now drop their connection immediately and re-enter `accept()`. Added regression test `test_consumer_reconnects_after_repeated_oversized_frames` (8 malformed clients + 1 good client, no sleeps/retries; fails with the old backlog=1). Evidence: isolated flaky test 10/10 passes (was 4/20), `.venv/bin/python -m pytest native/endpoint_security/Tests -q` → 6 passed, `swift test --package-path native/endpoint_security` → 16 tests, 0 failures.

## 3. Important constraints

- Notification-only. No blocking, no authorization decisions, no automatic remediation.
- Separate entitlement/signing/approval workflow; no silent extension installation.
- Extension failure must not destabilize macOS.
- Do not claim complete visibility from any single API.

## 4. Testing (your scope only)

```
swift test --package-path native/endpoint_security
swift test --package-path native/oslog_bridge
python -m pytest integrations/osquery/tests integrations/santa/tests integrations/objective_see/tests -q
```
Run only the component you just changed. Do **not** run the whole test suite. Do not test plan documents.

## 5. DONE marking

Set header to `DONE` when your gate tasks are DONE. Tick each task `[x] DONE — <test command + result>`. Update `progress/agent-09.json`. Do not edit phase files — agent-00 owns them.
