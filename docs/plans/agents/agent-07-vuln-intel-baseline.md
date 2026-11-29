# Agent 07 — Vulnerability, Threat Intelligence and Baselines

**Plan status:** DONE
**Agent ID:** `agent-07`
**Phases:** 2, 5
**Source:** `docs/First.md` §3 (Module 13), §4.3, §4.4, §7.4, §13, §14 (Phase 2)

## 0. MANDATORY WORKING RULES (apply to every task)

- **Own your lane.** Only create/modify `modules/vuln_hunter/**`, `core/baselines/**`, `core/threat_intel/**`, `rules/correlations/**`, `integrations/virustotal/**`, this file, and `progress/agent-07.json`. Everything else is read-only.
- **Implement → add tests → DONE.** After finishing any unit of work, immediately add focused tests for the code you just wrote. A task is not DONE without its own passing tests.
- **Test code, not plans.** Tests import and exercise implementation code and rule evaluation. **Never write a test that reads or validates `.md` plan files, ownership JSON, or progress JSON.**
- **Test only what you wrote.** Run only your own test paths listed in §4. **Never run bare `pytest`** — other agents' code is incomplete and their failures are not yours.
- **Mark DONE in files.** Update the `**Plan status:**` header, tick checkboxes to `[x] DONE — <evidence>`, and update `progress/agent-07.json`. Phase files are owned by agent-00 — report DONE in your own files; agent-00 flips the phase.

## Exclusive ownership

`modules/vuln_hunter/**`, `core/baselines/**`, `core/threat_intel/**`, `rules/correlations/**`, `integrations/virustotal/**`, this file, `progress/agent-07.json`.

**Read-only:** `core/contracts/**`, `core/detection/**`, `core/storage/**`, `schemas/**`, `integrations/yara/**` (agent-05), other modules/rules.

## Read-only dependencies

agent-01 T-01-01, -06, -07, -10, -11 (module manager, storage, findings, detection engine, example module).

---

## 1. Scope

VulnHunter module plus the shared Threat Intelligence and Baseline engines and cross-module correlation rules. These are Phase 2/5 capabilities.

## 2. Task checklist

- [x] **T-07-01 VulnHunter inventory normalization** DONE — `python -m pytest modules/vuln_hunter/tests -q`: 23 passed (collector, normalizer, detection rules; synthetic fixtures only)
- [x] **T-07-02 Vendor-aware version matching** DONE — `python -m pytest core/threat_intel/tests -q`: 16 passed (version_matcher: affected-only matching, vendor-aware, fixed-version wins, prioritize/summarize)
- [x] **T-07-03 Feed integration interfaces** DONE — `python -m pytest core/threat_intel/tests -q`: 27 passed (feeds: NVD/OSV/vendor/homebrew opt-in, freshness TTL, stale surfaced, monkeypatched fetch — no live network)
- [x] **T-07-04 Threat Intelligence IOC store** DONE — `python -m pytest core/threat_intel/tests -q`: 38 passed (IOC normalization, hash/IP/domain matching, source attribution, confidence, first/last seen, expiration, tags; expired excluded; local-only default)
- [x] **T-07-05 Reputation interfaces + credential handling** DONE — `python -m pytest integrations/virustotal/tests -q`: 9 passed (opt-in gate, hash-only /files lookup, no upload method, Keychain interface, enrichment logged)
- [x] **T-07-06 Baseline Engine** DONE — `python -m pytest core/baselines/tests core/threat_intel/tests -q`: 46 passed (snapshots, compare, diff findings, scope-scoped — never universal)
- [x] **T-07-07 Correlation rules + four example chains** DONE — `python -m pytest core/baselines/tests core/threat_intel/tests -q`: 58 passed (4 correlation chains fire only when all contributing observations exist; investigation-lead semantics)
- [x] **T-07-08 Docs & fixtures** DONE — `python -m pytest modules/vuln_hunter/tests -q`: 36 passed (module.py wiring + fixtures; README, synthetic feed/IOC/baseline/correlation fixtures, sample output)

## 3. Important constraints

- External lookups opt-in, hash-only by default, never auto-upload files, credentials in Keychain, log all enrichment.
- Version matching must be vendor-aware.
- No secrets in SQLite.

## 4. Testing (your scope only)

```
python -m pytest modules/vuln_hunter/tests -q
python -m pytest core/baselines/tests core/threat_intel/tests -q
python -m pytest integrations/virustotal/tests -q
```
Run only the component you just changed. **Never run bare `pytest`.** Do not test plan documents.

## 5. DONE marking

Set header to `DONE` when your gate tasks are DONE. Tick each task `[x] DONE — <test command + result>`. Update `progress/agent-07.json`. Do not edit phase files — agent-00 owns them.
