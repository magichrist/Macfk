# MacSOC Architecture

**Product:** Modular macOS Blue Team & Digital Forensics Workbench
**Source of truth:** docs/First.md
**Owned by:** agent-00 (Technical Architect / Integration Lead) — frozen shared architecture

---

## 1. Architecture decision

Hybrid architecture:

- **Python** is responsible for orchestration, module management, detection, parsing, reporting, and integration.
- **Swift** is responsible for native macOS APIs and system extensions where necessary (Endpoint Security, Network Extension, OSLogStore, Security framework code signing).

Native Swift work is a **separate track** (docs/architecture/native-feasibility.md) and must not block the Python-only MVP.

## 2. Technology stack

| Area | Technology |
| --- | --- |
| Main language | Python 3.12+ |
| Native macOS components | Swift |
| Native APIs | Apple Security, Endpoint Security, Network Extension, OSLog, Core Services |
| Data validation | Pydantic |
| Configuration | YAML |
| Local database | SQLite (migrations, WAL, foreign keys) |
| Async orchestration | asyncio |
| Detection rules | YAML (declarative, versioned) + YARA |
| TUI | Textual |
| Command interface | Typer |
| Testing | pytest |
| Packaging | Python package + signed macOS components |

## 3. Module boundaries

Every investigation area is an independent module with its own manifest,
collector, normalizer, tests, and documentation. Modules never invent their own
finding/observation structure — they import from the frozen `core/contracts/`.

| Module | Purpose |
| --- | --- |
| SystemProfiler | System inventory and security posture discovery |
| ProcHunter | Process enumeration and suspicious process investigation |
| NetHunter | Network connection and communication investigation |
| MalwareHunter | Malware discovery and suspicious executable analysis |
| PersistenceHunter | Persistence mechanism discovery (launchd, cron, login items, ...) |
| PrivacyHunter | TCC permission and privacy grant audit |
| HardeningAudit | macOS security configuration assessment |
| FileHunter | Suspicious filesystem activity and integrity investigation |
| LogHunter | Unified Log collection and security event investigation |
| AccountHunter | Local identity and authentication investigation |
| ExtensionHunter | System/kernel extension and DriverKit inspection |
| DeviceHunter | Peripheral and hardware security inspection |
| VulnHunter | Software inventory and vulnerability assessment |
| BrowserHunter | Browser security and extension investigation |
| DataGuard | Ransomware-like behavior and data exfiltration detection |
| ForensicKit | Evidence collection and incident investigation |

Each module implements the `SecurityModule` protocol (`describe()`,
`async run(context, options) -> ModuleResult`) and returns a standard
`ModuleResult` (statuses: SUCCESS, PARTIAL, FAILED, SKIPPED, UNSUPPORTED).

## 4. Shared platform services

| Service | Responsibility |
| --- | --- |
| Module Manager | Discover, load, and launch modules; check compatibility, dependencies, and permissions; validate result schemas |
| Execution Engine | Run modules with timeouts, argument-array subprocesses, output caps, and exit-code preservation |
| Permissions | Least-privilege execution model (Level 0 user → Level 3 system extension) |
| Event Bus | In-process event distribution between modules and services |
| Normalization | Normalize collector output into shared Observation / Event shapes |
| Detection Engine | Load declarative YAML rules, evaluate observations/events, calculate severity and confidence, deduplicate |
| Baseline Engine | Establish and compare normal system state (OS build, hardware, user scoped) |
| Threat Intelligence | Hash/IP/domain reputation, IOC storage, opt-in external lookups |
| Findings | Alert lifecycle, severity/confidence classification, suppression |
| Evidence Manager | Evidence registration, hashing, integrity checks, retention |
| Reporting Engine | Module, posture, malware, persistence, network, incident, forensic reports (JSON, JSONL, Markdown, HTML, CSV, ZIP) |
| Storage | SQLite persistence with WAL, migrations, foreign keys, transactions |
| Logging | Python logging / structured logs; secrets redacted from displayed output |

## 5. Data flow

```
                           MACSOC WORKBENCH
                                  |
              +-------------------+-------------------+
              |                                       |
            TUI                                 Module Launcher
              |                                       |
              +-------------------+-------------------+
                                  |
                           MODULE MANAGER
                                  |
        +-------------------------+-------------------------+-------------------------+
        |                         |                                                 |
    ProcHunter                NetHunter                                         MalwareHunter
        |                         |                                                 |
        +-------------------------+-------------------------+-------------------------+
                                                            |
                                                     COMMON INTERFACES
                                                            |
        +-------------------------+-------------------------+-------------------------+
        |                         |                                                 |
      Collectors              Parsers                                         Integrations
        |                         |                                                 |
        +-------------------------+-------------------------+-------------------------+
                                                            |
                                                     NORMALIZATION
                                                            |
                                              +-------------+-------------+
                                              |                           |
                                           OBSERVATIONS                EVENTS
                                              |                           |
                                              +-------------+-------------+
                                                            |
                                                     DETECTION ENGINE
                                              +-----------+-----------+
                                              |           |           |
                                            Rules     Baselines    Correlation
                                              |           |           |
                                              +-----------+-----------+
                                                            |
                                                     FINDING MANAGER
                                              +-----------+-----------+-----------+
                                              |           |           |         |
                                            SQLite    Evidence    Reporting   Timeline
                                              |           |           |         |
                                              +-----------+-----------+-----------+
                                                            |
                                                   INCIDENT TIMELINE
```

## 6. Module contract

Every module has:

- A manifest (`manifest.yaml`, validated against `schemas/module_manifest.schema.json`)
- A version and description
- Required OS and architectures
- Required permissions (descriptive + runtime-enforced)
- Dependencies
- Execution options
- Collection logic, normalization logic, detection rules
- Tests and documentation

A module that cannot inspect a protected resource returns `PARTIAL` with an
explicit `collection_gap` — never silent success with incomplete coverage.

## 7. Permissions and privilege model

- **Level 0 — User-level:** no elevation (basic system info, current-user processes, installed apps).
- **Level 1 — Optional root:** specific inspection operations (system-wide persistence, certain process metadata).
- **Level 2 — User-granted privacy access:** Full Disk Access, protected logs, via Apple's consent mechanisms.
- **Level 3 — Native system extension:** Endpoint Security, Network Extension — dedicated signing, entitlement, and approval workflows.

Required permissions are displayed before execution; all first-release modules are read-only.

## 8. Read-only by default

No automatic process termination, file deletion, quarantine, LaunchAgent/LaunchDaemon
unloading, account disabling, firewall modification, permission modification,
network filtering, or application blocking in the first release.

## 9. Native macOS integration

Swift system extension(s) under `native/`: Endpoint Security (notification-only,
separate entitlement/signing/approval), Network Extension (separate track), OSLog
bridge. Native work does not block the Python MVP (see T-00-08).
