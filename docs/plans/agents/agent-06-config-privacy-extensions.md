# Agent 06 — Configuration, Privacy and Extensions

**Plan status:** DONE
**Agent ID:** `agent-06`
**Phases:** 1, 2
**Source:** `docs/First.md` §3 (Modules 01, 06, 07, 11), §11, §14, §23

## 0. MANDATORY WORKING RULES (apply to every task)

- **Own your lane.** Only create/modify the four module directories, `rules/privacy/**`, `rules/hardening/**`, this file, and `progress/agent-06.json`. Everything else is read-only.
- **Implement → add tests → DONE.** After finishing any unit of work, immediately add focused tests for the code you just wrote. A task is not DONE without its own passing tests.
- **Test code, not plans.** Tests import and exercise implementation code and rule evaluation. **Never write a test that reads or validates `.md` plan files, ownership JSON, or progress JSON.**
- **Test only what you wrote.** Run only your own module test paths listed in §4. **Never run bare `pytest`** — other agents' code is incomplete and their failures are not yours.
- **Mark DONE in files.** Update the `**Plan status:**` header, tick checkboxes to `[x] DONE — <evidence>`, and update `progress/agent-06.json`. Phase files are owned by agent-00 — report DONE in your own files; agent-00 flips the phase.

## Exclusive ownership

`modules/system_profiler/**`, `modules/privacy_hunter/**`, `modules/hardening_audit/**`, `modules/extension_hunter/**`, `rules/privacy/**`, `rules/hardening/**`, this file, `progress/agent-06.json`.

**Read-only:** `core/contracts/**`, `core/detection/**`, `core/findings/**`, `schemas/**`, other modules/rules. The **master** permission document `docs/permissions/**` belongs to agent-10; your permission matrix goes in your module READMEs.

## Read-only dependencies

agent-01 T-01-01, -02, -05, -07, -10 (module manager, execution, normalization, findings, detection engine).

---

## 1. Scope

Four independent modules: SystemProfiler, PrivacyHunter, HardeningAudit, ExtensionHunter. Priority from First.md §23: **PrivacyHunter and HardeningAudit, then SystemProfiler**; ExtensionHunter in Phase 2. Standard per-module layout required.

## 2. Task checklist

- [x] **T-06-01 SystemProfiler inventory** — Hardware, CPU/GPU, architecture (Apple Silicon/Intel), RAM/storage, macOS version/build, kernel, applications, packages, users/groups, administrators, services, system/kernel extensions, profiles, MDM enrollment. Acceptance: synthetic system-info fixtures parsed; architecture detection tested for arm64/x86_64. — `python -m pytest modules/system_profiler/tests -q` → 51 passed.
- [x] **T-06-02 Security posture snapshot** — FileVault, Secure Boot where observable, SIP, Gatekeeper, Firewall, software update config, security software inventory, collection-capability report. Acceptance: unavailable checks reported as incomplete, never as "secure". — `python -m pytest modules/system_profiler/tests -q` → 51 passed (posture checks yield PARTIAL + collection gaps; enabled=None never matches 'disabled' rules).
- [x] **T-06-03 PrivacyHunter TCC assessment** — DONE — `python -m pytest modules/privacy_hunter/tests -q` → 35 passed. TCC.db read-only parsing, app identity via codesign, rules/privacy/ MAC-PRIV-001/002/003 plus Python combination and recent-change checks, false-positive regressions (Apple-signed, denied), PARTIAL + collection gap when TCC unavailable.
- [x] **T-06-04 HardeningAudit + `rules/hardening/`** — SIP, FileVault, Gatekeeper, Firewall, Secure Boot, auto updates, Remote Login/Management, Screen Sharing, guest account, password policies, login window, profiles/MDM, exposed services, recovery config where observable. Support **custom profiles**, not one hardcoded policy. Acceptance: two different profiles produce different results; compliance-style checklist output. — `python -m pytest modules/hardening_audit/tests -q` → 33 passed (fixed test fake signatures to match `module.run`'s `collect_all` kwargs).
- [x] **T-06-05 ExtensionHunter** — System/kernel extensions, Endpoint Security/Network extensions, DriverKit, publisher, Team ID, signing, activation/approval status, security software components, VPN, content filters, unexpected installs. Acceptance: publisher verification fixture; unsigned/unknown publisher flagged as finding not fact. — `python -m pytest modules/extension_hunter/tests -q` → 27 passed.
- [x] **T-06-06 Permission matrix (module-level)** — Per-module permission requirements and runtime explanations in each module README; feed content request to agent-10 for master doc. Acceptance: every permission has a stated reason and a reduced-privilege behavior. — READMEs written for all four modules with permission tables; manifest permission fields validated against `schemas/module_manifest.schema.json` (new `tests/test_manifest.py` in each module).
- [x] **T-06-07 Docs & version-specific fixtures** — README per module, synthetic fixtures spanning supported macOS versions, sample outputs. Acceptance: no live Mac dependency. — READMEs with sample output for all four modules; fixtures include sw_vers for macOS 14/15/16; all 147 tests use synthetic fixtures only.

## 3. Important constraints

- Respect macOS privacy controls: never bypass TCC, never silently change permissions.
- Report unavailable data as **incomplete**, not automatically secure.
- Read-only; no MDM/profile modification.

## 4. Testing (your scope only)

**Reorder note (First.md §23 takes precedence over plan order):** PrivacyHunter and HardeningAudit are implemented before SystemProfiler; ExtensionHunter (Phase 2) is implemented last since it is independent and unblocked.


```
python -m pytest modules/system_profiler/tests -q
python -m pytest modules/privacy_hunter/tests -q
python -m pytest modules/hardening_audit/tests -q
python -m pytest modules/extension_hunter/tests -q
```
Run only the module you just changed. Do **not** run bare `pytest`. Do not test plan documents.

## 5. DONE marking

Set header to `DONE` when your gate tasks are DONE. Tick each task `[x] DONE — <test command + result>`. Update `progress/agent-06.json`. Do not edit phase files — agent-00 owns them.
