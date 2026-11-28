# MacSOC Security Review & Release Checklist

**Owner:** agent-10 (QA and Security Engineering)
**Reviewed:** `docs/architecture/threat-model.md` (agent-00, read-only)
**Status:** Draft
**Scope:** Threat-model coverage, security-test status, release checklist,
known-limitations register.

## 1. Threat model review (docs/architecture/threat-model.md)

The threat model lists 12 threats. Each is mapped below to its test-coverage
status. Tests use synthetic fixtures only; nothing depends on the developer's
live Mac.

| # | Threat | Mitigation owner | Linked test area | Agent-10 test coverage | Status |
|---|--------|------------------|------------------|------------------------|--------|
| 1 | Malicious local files | agent-03 / agent-05 | tests/security/ (malformed input) | — | Pending module parsing implementation |
| 2 | Malformed plist data | agent-03 (persistence), agent-06 (profiles) | tests/security/ (invalid plist) | — | Pending module parsing implementation |
| 3 | Malformed Mach-O files | agent-04 / agent-05 | tests/security/ (Mach-O handling) | — | Pending module parsing implementation |
| 4 | Malicious YARA inputs | agent-05 | tests/integration/ (YARA rule failures) | — | Pending YARA integration |
| 5 | Corrupted database files | agent-01 (storage) | tests/security/ (database corruption) | `tests/unit/test_security_database_corruption.py` | Covered |
| 6 | Malicious module manifests | agent-00 / agent-01 | tests/security/ (untrusted manifests) | `tests/unit/test_security_manifests.py` | Covered |
| 7 | Untrusted third-party integrations | agent-01 (integrations) | tests/integration/ (external service failure) | — | Pending integration implementation |
| 8 | Command injection | agent-01 (execution) | tests/security/ (command injection) | Covered by agent-01 `core/execution/tests/test_subprocess_runner.py` (injection, redaction, timeout, truncation) | Covered (agent-01) |
| 9 | Symlink attacks | agent-03 / agent-08 | tests/security/ (symlink traversal) | — | Pending module implementation |
| 10 | Race conditions | agent-01 (execution/storage) | tests/security/ (timeouts, race conditions) | — | Timeout covered by agent-01; race conditions pending |
| 11 | Evidence tampering | agent-08 (evidence) | tests/security/ (evidence integrity) | — | Pending ForensicKit/data_guard implementation |
| 12 | Privileged helper compromise | agent-00 / agent-01 | tests/permissions/ (privilege-boundary) | `tests/permissions/test_permission_boundary.py` | Covered |

### Critical defects

No unresolved critical defect has been identified in existing product code.
All threats whose mitigation code exists (storage, manifest loader, execution
runner, permissions context) have agent-10 test coverage. Threats 1, 2, 3, 4, 7,
9, 10, 11 depend on module implementations (agent-03/04/05/06/08) that are not
yet complete; they are tracked as notes/blockers in `progress/agent-10.json` and
are not defects in current code.

## 2. Security controls verified

- All subprocess execution uses argument arrays; `shell=True` is not part of the
  `run_command` API. Injection-shaped arguments pass through as literal data.
- Secret-like substrings are redacted from captured subprocess output before
  storage or display.
- Every subprocess call bounds wall-clock time and caps stdout/stderr size.
- Executable paths are validated before spawning; missing/non-executable tools
  are recorded as errors, not crashes.
- Module manifests are validated against the frozen JSON schema before loading;
  untrusted manifests are rejected.
- Module results are validated against the frozen schema; a failing module never
  crashes the workbench (failure isolation).
- Missing required permissions are reported as `PARTIAL` with an explicit
  `collection_gap` — never silent success with incomplete coverage.
- No passwords, tokens, cookies, or auth secrets are stored in SQLite.

## 3. Release checklist

- [ ] All agent-10 scoped suites green:
  - `python -m pytest tests/unit -q`
  - `python -m pytest tests/integration -q`
  - `python -m pytest tests/regression -q`
  - `python -m pytest tests/permissions -q`
  - `python -m pytest tests/performance -q` (when performance suite exists)
- [ ] Threat-model review complete: every threat has test coverage or a tracked
  blocker/note naming the owning agent.
- [ ] `docs/reports/compatibility.md` published (tested-vs-supported matrix).
- [ ] `docs/reports/release-validation.md` produced (T-10-08, only after all six
  phase gates are DONE).
- [ ] Known-limitations register (section 4 below) reviewed with agent-00.
- [ ] No unresolved critical defect unreported.

## 4. Known-limitations register

| Limitation | Impact | Owner | Tracking |
|------------|--------|-------|----------|
| Compatibility matrix validated on a single host (Apple Silicon arm64) only | Intel/Rosetta/multi-OS untested | agent-10 | docs/reports/compatibility.md |
| Plist/Mach-O/YARA malformed-input tests pending | Module-dependent | agent-03/04/05 | progress/agent-10.json blockers |
| Symlink traversal / evidence-integrity tests pending | Module-dependent | agent-03/08 | progress/agent-10.json blockers |
| External service failure / integration tests pending | Integration-dependent | agent-01/agent-05 | progress/agent-10.json blockers |
| Race-condition tests beyond subprocess timeout pending | agent-01 execution/storage | agent-01 | progress/agent-10.json notes |
| Native Endpoint Security extension signing/sandbox not reviewed | phase-4 | agent-09 | phase-4 gate |
