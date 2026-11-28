I recommend treating this as a proper product with a modular architecture, independent investigation tools, and a shared SOC intelligence layer.

I've structured the plan as a builder-agent specification. It includes the complete product scope, all modules, technical architecture, implementation order, agent assignments, interfaces, testing requirements, and acceptance criteria.

The working name is **MacSOC**. It can be renamed later.

# **MacSOC**

Modular macOS Blue Team & Digital Forensics Workbench

Local-first

Modular tools

Apple Silicon + Intel

Read-only by default

**Product objective**

Provide a collection of independently usable macOS security investigation tools, coordinated through a keyboard-driven workbench and a shared detection, evidence, and intelligence engine.

# MacSOC — Complete Project Blueprint

**Product:** MacSOC\
**Category:** macOS Blue Team / SOC / Endpoint Security / DFIR Toolkit\
**Document:** Product Requirements, Architecture, Engineering Roadmap and Builder-Agent Instructions\
**Status:** Initial engineering specification\
**Primary design:** Modular, local-first, keyboard-driven security workbench

---

# 1. Product vision

Build a professional macOS security toolkit consisting of independent security and forensic tools.

MacSOC must not be one enormous scanner with hundreds of unrelated checks. Each investigation area must have its own module, execution logic, rules, tests, and reporting.

The product should resemble a modular security workbench where an analyst can open one tool, investigate a specific problem, inspect evidence, and optionally correlate its findings with other tools.

Examples:

- Investigate running processes.
- Discover malware and suspicious executables.
- Examine network connections.
- Investigate launchd persistence.
- Detect suspicious permission grants.
- Assess macOS security configuration.
- Monitor filesystem changes.
- Examine authentication events.
- Investigate system extensions.
- Collect forensic artifacts.
- Build an incident timeline.

The individual tools must work independently. The shared platform should provide module discovery, data normalization, detection, correlation, evidence storage, and reporting.

## 1.1 Target users

1. SOC analysts.
2. Blue team engineers.
3. DFIR investigators.
4. macOS security researchers.
5. System administrators.
6. Security consultants performing authorized endpoint assessments.

## 1.2 Product principles

- Modular rather than monolithic.
- Keyboard-first interaction.
- Local-first operation.
- No mandatory cloud account.
- Read-only by default.
- Least-privilege execution.
- Evidence-backed detections.
- Explainable detection rules.
- Independent module execution.
- Optional native macOS integrations.
- Apple Silicon and Intel compatibility.
- No automatic destructive remediation.
- Graceful operation when permissions are unavailable.

## 1.3 Explicit non-goals for the first release

Do not attempt to build:

- A full commercial EDR replacement.
- A centralized multi-tenant SOC platform.
- An antivirus engine that claims to detect every malware family.
- A kernel-level driver.
- An automatic malware-removal utility.
- An automatic firewall policy manager.
- A password recovery tool.
- A memory acquisition system.
- A remote surveillance or administration system.

These can become separate future projects or integrations.

---

# 2. Product experience

MacSOC should have three execution layers.

## Layer A — Independent tools

Every investigation module must be independently accessible.

Examples:

- ProcHunter
- NetHunter
- MalwareHunter
- PersistenceHunter
- PrivacyHunter
- LogHunter

Opening a module should not require running a full system scan first.

## Layer B — Security workbench

The workbench provides a common interface for all modules.

The initial interface should be a keyboard-driven TUI.

Main sections:

1. Overview
2. Tools
3. Findings
4. Alerts
5. Timeline
6. Evidence
7. Threat Intelligence
8. Baselines
9. Reports
10. Settings

The workbench should support searching, filtering, selecting tools, inspecting findings, and launching individual investigations.

## Layer C — SOC intelligence engine

The intelligence engine consumes normalized data from individual modules.

It should:

- Correlate related findings.
- Identify relationships between processes, files, permissions, network connections, and persistence.
- Maintain threat indicators.
- Apply detection rules.
- Build incident timelines.
- Deduplicate alerts.
- Maintain finding history.
- Generate investigation summaries.

Example:

An executable is discovered in a temporary directory.

ProcHunter identifies that it is unsigned.

PersistenceHunter finds that it is referenced by a LaunchAgent.

NetHunter finds an outbound connection belonging to its process.

The detection engine combines these observations into one investigation instead of three unrelated alerts.

---

# 3. Complete module catalog

The project initially consists of 16 modules.

Each module is an independent product component and must have its own tests, documentation, configuration, and output.

## Module 01 — SystemProfiler

**Purpose:** Complete system inventory and security posture discovery.

### Features

- Hardware inventory.
- CPU and GPU information.
- Apple Silicon / Intel architecture identification.
- RAM and storage inventory.
- macOS version and build.
- Kernel information.
- Installed applications.
- Installed packages.
- Local users and groups.
- Administrator accounts.
- Running services.
- System extensions.
- Kernel extension inventory.
- Configuration profiles.
- MDM enrollment status.
- FileVault status.
- Secure Boot status where observable.
- SIP status.
- Gatekeeper status.
- Firewall status.
- Software update configuration.
- Security software inventory.

### Output

- System profile.
- Installed software inventory.
- Security posture snapshot.
- Collection capability report.

## Module 02 — ProcHunter

**Purpose:** Process enumeration and suspicious process investigation.

### Features

- Full process enumeration.
- PID and parent PID.
- Process tree visualization.
- Executable paths.
- Command-line arguments.
- User and group ownership.
- UID and privilege level.
- Process start times.
- CPU and memory consumption.
- Code-signature verification.
- Team ID and signing identifier.
- Notarization assessment.
- Loaded dynamic libraries where accessible.
- Open files.
- Process-associated network connections.
- Executables launched from temporary directories.
- Suspicious parent-child relationships.
- Apple-process impersonation indicators.
- Processes with unusual privilege levels.
- Executable hash collection.

### Detection examples

- Shell launched by an unusual office application.
- Script interpreter launched by an unexpected parent process.
- Unsigned executable running from a user-writable directory.
- Process impersonating an Apple component.
- Unexpected command execution by a background service.

### Output

- Process inventory.
- Process tree.
- Suspicious process findings.
- Executable metadata and hashes.

## Module 03 — NetHunter

**Purpose:** Network connection and communication investigation.

### Features

- TCP connection enumeration.
- UDP socket enumeration.
- Listening ports.
- Local and remote addresses.
- Connection-to-process attribution.
- DNS resolver configuration.
- Routing table inspection.
- Network interface inventory.
- Proxy configuration.
- VPN configuration inventory.
- Firewall configuration.
- Suspicious outbound connections.
- Unusual listening services.
- External IP reputation.
- Domain reputation.
- Periodic connection analysis.
- Connection frequency analysis.
- DNS anomaly indicators.
- Network traffic capture integration.

### Advanced features

- Process-specific network baselines.
- Detecting unusual recurring connections.
- Detecting newly communicating executables.
- Comparing destination IPs with threat intelligence.
- Tracking process-to-domain relationships.
- Network event timeline.

### Important limitation

Snapshot-based socket enumeration is not continuous network surveillance.

Continuous network inspection requires a separate native monitoring component or an approved network integration.

Do not claim packet-level or DNS visibility when the collection source only provides socket snapshots.

## Module 04 — MalwareHunter

**Purpose:** Malware discovery and suspicious executable analysis.

### Features

- SHA-256 hashing.
- YARA scanning.
- Mach-O executable identification.
- Universal binary analysis.
- Embedded script inspection.
- Application bundle inspection.
- Code-signature inspection.
- Notarization verification.
- Quarantine metadata inspection.
- Known malware hash matching.
- Known malware indicator matching.
- Suspicious executable discovery.
- XProtect-related detection evidence.
- Gatekeeper-related evidence.
- Malware reputation lookup.
- Suspicious executable path analysis.
- Detection result history.

### Integrations

- YARA.
- ClamAV as an optional scanner.
- VirusTotal API.
- Apple XProtect.
- Gatekeeper.
- Objective-See tools where appropriate.

### Detection requirements

Do not classify every unsigned binary as malware.

Distinguish:

- Unsigned executable.
- Invalid signature.
- Ad-hoc signature.
- Apple-signed executable.
- Developer ID-signed executable.
- Notarization status.
- Known malicious hash.
- YARA match.
- Suspicious behavioral evidence.

### Output

- File analysis report.
- Signature report.
- Hash reputation report.
- YARA matches.
- Malware findings.

## Module 05 — PersistenceHunter

**Purpose:** Discover mechanisms used to maintain execution after reboot, login, or other system events.

### Features

- LaunchAgents.
- LaunchDaemons.
- User login items.
- Background Task Management database.
- Cron entries.
- At jobs.
- Periodic scripts.
- Login hooks.
- Logout hooks.
- Shell startup files.
- Application helper processes.
- SMAppService registrations.
- System extension registrations.
- Configuration profiles.
- Browser startup extensions.
- Executable reference validation.
- Launchd domain-aware duplicate analysis.
- Missing executable analysis.
- File ownership and permissions.
- Signature verification.
- Persistence change history.

### Detection requirements

- Understand system, GUI, user, and other launchd domains.
- Distinguish configured jobs from loaded jobs.
- Distinguish loaded jobs from currently running processes.
- Handle multiple launchd plists with the same label correctly.
- Account for disabled and conditional services.
- Avoid treating Apple system-volume anomalies as malware.
- Identify the configured executable rather than treating every argument as an executable path.

### Output

- Persistence inventory.
- Loaded-job inventory.
- Suspicious persistence findings.
- Launchd configuration report.

The previously developed scheduling auditor should be incorporated into this module after its detection logic is covered by regression tests.

## Module 06 — PrivacyHunter

**Purpose:** Audit permissions granted to applications and services.

### Features

- Transparency, Consent, and Control (TCC) permission assessment.
- Full Disk Access.
- Accessibility.
- Input Monitoring.
- Screen Recording.
- Microphone.
- Camera.
- Location.
- Contacts.
- Calendars.
- Automation.
- AppleEvents.
- Protected folders.
- Application identity.
- Permission grant and modification events.
- Suspicious permission combinations.

### Detection examples

- Unknown application with Accessibility access.
- Unsigned application with Full Disk Access.
- Recently modified sensitive permissions.
- Unexpected screen-recording authorization.
- Application with excessive permissions relative to its purpose.

### Requirements

- Respect macOS privacy restrictions.
- Do not bypass TCC.
- Do not silently modify permissions.
- Explain when Full Disk Access is required.
- Report unavailable data as incomplete, not automatically secure.

## Module 07 — HardeningAudit

**Purpose:** Evaluate macOS security configuration.

### Features

- System Integrity Protection.
- FileVault.
- Gatekeeper.
- Firewall.
- Secure Boot.
- Automatic security updates.
- Remote Login.
- Remote Management.
- Screen Sharing.
- Guest account.
- Password policies.
- Login window settings.
- Configuration profiles.
- MDM policies.
- Unnecessary exposed services.
- Recovery configuration where observable.
- Application security configuration.
- Security-related preference inspection.

### Output

- Hardening assessment.
- Security configuration findings.
- Recommended remediation.
- Compliance-style checklist.

Support custom profiles rather than hardcoding one universal security policy.

## Module 08 — FileHunter

**Purpose:** Suspicious filesystem activity and integrity investigation.

### Features

- Recently created executables.
- Recently modified files.
- Hidden executable discovery.
- Suspicious filesystem paths.
- File permission inspection.
- Ownership inspection.
- Symbolic-link analysis.
- Mach-O identification.
- Script discovery.
- Application bundle integrity.
- Quarantine attribute inspection.
- Hash comparison.
- Baseline comparison.
- FSEvents-based change monitoring.
- Persistence-directory change monitoring.
- Suspicious file naming and extension indicators.

### Advanced features

- File creation timeline.
- Modification frequency analysis.
- Unexpected system/application bundle changes.
- Correlation between new files and persistence entries.
- Baseline snapshots.

### Important limitation

FSEvents is a directory-hierarchy change notification mechanism, not a complete record of every file access or modification operation.

Use Endpoint Security events or another suitable source when operation-level file telemetry is required.

## Module 09 — LogHunter

**Purpose:** Unified Log collection and security event investigation.

### Features

- Unified Logging collection.
- Authentication events.
- Login and logout events.
- Sudo execution.
- SSH activity.
- Application execution evidence.
- Launchd activity.
- TCC permission changes.
- XProtect-related events.
- Gatekeeper events.
- System extension events.
- Network-related events.
- Software installation activity.
- System configuration changes.
- Crash and abnormal termination events.
- Custom predicates.
- Time-range filtering.
- Event export.

### Advanced features

- Event correlation.
- Timeline construction.
- Suspicious activity patterns.
- Repeated authentication failures.
- Unexpected system service activation.
- Security configuration changes.

### Output

- Searchable log results.
- Event timeline.
- Security event report.
- Exportable event records.

## Module 10 — AccountHunter

**Purpose:** Local identity and authentication investigation.

### Features

- Local user enumeration.
- Group membership.
- Administrator enumeration.
- Service account discovery.
- New account discovery.
- Login history.
- Failed login analysis.
- Sudo activity.
- SSH configuration.
- Authorized keys.
- Remote Login status.
- Active user sessions.
- Privilege changes.
- Authentication logs.
- Account-related configuration.

### Detection examples

- Unexpected administrator account.
- Unexpected SSH authorized key.
- Unexpected Remote Login activation.
- Privilege group modification.
- Abnormal authentication patterns.

## Module 11 — ExtensionHunter

**Purpose:** Inspect software components that extend macOS capabilities.

### Features

- System extension inventory.
- Kernel extension inventory.
- Endpoint Security extensions.
- Network extensions.
- DriverKit components.
- Extension publisher.
- Team ID.
- Signing status.
- Activation status.
- Approval status.
- Installed security software components.
- VPN extensions.
- Content filters.
- Unexpected extension installations.
- Extension history where available.

### Output

- Extension inventory.
- Publisher verification.
- Security extension report.

## Module 12 — DeviceHunter

**Purpose:** Peripheral and hardware security inspection.

### Features

- USB inventory.
- USB vendor and product IDs.
- Connected storage devices.
- External disk inventory.
- Bluetooth device inventory.
- Paired device inventory.
- iPhone/iPad pairing information where accessible.
- Device connection events.
- New device alerts.
- External storage changes.
- Device metadata.
- Removable storage security configuration.

### Advanced features

- Unknown USB storage detection.
- USB connection timeline.
- Correlation between device insertion and filesystem activity.
- Unexpected removable-storage use.

Do not automatically block or eject peripherals.

## Module 13 — VulnHunter

**Purpose:** Software inventory and vulnerability assessment.

### Features

- Installed application inventory.
- Application version discovery.
- Unsupported software.
- Outdated software.
- CVE matching.
- Vulnerable system components.
- Browser versions.
- Browser extensions.
- Package inventory.
- Homebrew inventory.
- Developer dependency inventory.
- Known vulnerable library identification.
- Security advisory matching.
- Vulnerability prioritization.

### Integrations

- NVD.
- OSV.
- Vendor security advisories.
- Homebrew metadata.

### Output

- Software inventory.
- Vulnerability list.
- Affected-version evidence.
- Remediation recommendations.

Version matching must be vendor-aware. Do not assume that every older-looking version is vulnerable or that every CVE applies to every build.

## Module 14 — DataGuard

**Purpose:** Detect ransomware-like behavior and possible data exfiltration.

### Features

- Rapid file modification detection.
- Unusual file renaming.
- Suspicious encryption activity indicators.
- Mass file deletion detection.
- Archive creation monitoring.
- Large outbound transfer indicators.
- Backup configuration changes.
- Time Machine configuration inspection.
- External storage activity.
- Sensitive directory access telemetry.
- Unusual process-to-file relationships.
- Backup interference indicators.

### Advanced features

- Per-process file modification baseline.
- Anomalous file change-rate detection.
- Correlation between file activity and network activity.
- Ransomware behavior alerts.
- Potential data-exfiltration investigation.

This module must clearly distinguish suspicious behavior from confirmed ransomware or confirmed exfiltration.

## Module 15 — ForensicKit

**Purpose:** Evidence collection and incident investigation.

### Features

- Live-response triage collection.
- System profile collection.
- Process snapshots.
- Network snapshots.
- Persistence collection.
- Unified Log exports.
- FSEvents artifact collection.
- Quarantine metadata.
- TCC-related evidence where authorized.
- Browser artifacts where authorized.
- Application metadata.
- Account information.
- Extension inventory.
- File metadata.
- SHA-256 hashes.
- Timestamp normalization.
- Evidence manifest.
- Chain-of-custody metadata.
- Investigation package export.

### Advanced features

- Incident timeline generation.
- Related-artifact correlation.
- Evidence deduplication.
- Multiple collection profiles.
- Case management.
- Evidence integrity verification.

### Requirements

- Preserve original files.
- Never silently alter collected evidence.
- Record collection time and source.
- Hash collected artifacts.
- Record collection failures and permission limitations.
- Separate raw evidence from derived findings.

Full memory acquisition is outside the first release. It requires its own platform research, security model, and validation.

## Module 16 — BrowserHunter

**Purpose:** Browser security and browser-related compromise investigation.

### Features

- Installed browser enumeration.
- Browser version assessment.
- Extensions and add-ons.
- Extension identifiers.
- Extension permissions.
- Extension signing and publisher information where available.
- Suspicious extension paths.
- Native messaging host inventory.
- Browser policy inspection.
- Download metadata.
- Quarantine metadata.
- Suspicious browser startup configuration.
- Browser-related persistence.
- Browser history and download artifacts when explicitly authorized.

### Privacy requirements

Browser history, cookies, authentication databases, and user browsing data are sensitive.

Do not collect credentials, cookies, or complete browsing history by default. Provide an explicit forensic collection profile and clear scope selection.

---

# 4. Shared platform services

The following components are not standalone investigation modules. They are shared platform capabilities used by all modules.

## 4.1 Module Manager

Responsibilities:

- Discover modules.
- Load module manifests.
- Check compatibility.
- Check dependencies.
- Determine permission requirements.
- Launch individual tools.
- Track execution.
- Capture outputs.
- Validate result schemas.
- Handle failures.
- Report module health.

Modules must not become tightly coupled.

## 4.2 Detection Engine

Responsibilities:

- Load detection rules.
- Evaluate observations.
- Evaluate events.
- Correlate evidence.
- Calculate severity.
- Assign confidence.
- Deduplicate findings.
- Track first-seen and last-seen timestamps.
- Apply explicit suppression rules.
- Link related findings.

Detection rules must be declarative and versioned.

Do not implement arbitrary executable Python code inside external detection rules.

## 4.3 Threat Intelligence

Responsibilities:

- Hash reputation.
- IP reputation.
- Domain reputation.
- Known malware indicators.
- Threat feed ingestion.
- IOC normalization.
- IOC expiration.
- Source attribution.
- Confidence and freshness.
- Local IOC matching.

External lookups must be opt-in.

Never upload a user's files automatically.

Hash-only lookups should be the default integration behavior where supported.

API credentials must be stored in macOS Keychain.

## 4.4 Baseline Engine

Responsibilities:

- Establish normal system state.
- Record normal processes.
- Record approved executables.
- Record expected persistence.
- Record normal network destinations.
- Record application inventory.
- Compare current state against historical state.
- Detect unexpected changes.
- Track baseline versions.

Baselines must be scoped to OS build, hardware, user, and configuration where relevant.

Never assume that a single machine's baseline is universal for every Mac.

## 4.5 Alert Manager

Responsibilities:

- Alert creation.
- Alert deduplication.
- Severity classification.
- Confidence classification.
- Investigation status.
- Analyst notes.
- Related finding references.
- Suppression management.
- Alert history.

## 4.6 Evidence Manager

Responsibilities:

- Evidence registration.
- Evidence hashing.
- Integrity checks.
- Collection metadata.
- Collection timestamps.
- Source tracking.
- Evidence relationships.
- Retention management.
- Investigation exports.

## 4.7 Reporting Engine

Report types:

- Module report.
- System posture report.
- Malware report.
- Persistence report.
- Network report.
- Incident report.
- Forensic collection report.
- Executive summary.

Export formats:

- JSON.
- JSONL.
- Markdown.
- HTML.
- CSV for tabular inventories.
- ZIP evidence package.

---

# 5. Technical architecture

## 5.1 Architecture decision

Use a hybrid architecture.

**Python is responsible for orchestration, module management, detection, parsing, reporting, and integration.**

**Swift is responsible for native macOS APIs and system extensions where necessary.**

Do not attempt to implement every macOS security integration by calling shell commands from Python.

### Technologies

| Area                    | Technology                                                                 |
| ----------------------- | -------------------------------------------------------------------------- |
| Main language           | Python 3.12+                                                               |
| Native macOS components | Swift                                                                      |
| Native APIs             | Apple Security, Endpoint Security, Network Extension, OSLog, Core Services |
| TUI                     | Textual                                                                    |
| Command interface       | Typer                                                                      |
| Data validation         | Pydantic                                                                   |
| Configuration           | YAML                                                                       |
| Local database          | SQLite                                                                     |
| Async orchestration     | asyncio                                                                    |
| Detection rules         | YAML + YARA                                                                |
| Logging                 | Python logging / structured logs                                           |
| Testing                 | pytest                                                                     |
| Packaging               | Python package + signed macOS application/helper components                |

Exact dependency versions must be pinned during implementation.

## 5.2 Architecture diagram

```
                       MACSOC WORKBENCH
                              |
                +-------------+-------------+
                |                           |
              TUI                    Module Launcher
                |                           |
                +-------------+-------------+
                              |
                       MODULE MANAGER
                              |
       +----------------------+----------------------+
       |                      |                      |
   ProcHunter              NetHunter           MalwareHunter
       |                      |                      |
       +----------------------+----------------------+
                              |
                       COMMON INTERFACES
                              |
       +----------------------+----------------------+
       |                      |                      |
    Collectors             Parsers              Integrations
       |                      |                      |
       +----------------------+----------------------+
                              |
                       NORMALIZATION
                              |
                 +------------+------------+
                 |                         |
              OBSERVATIONS               EVENTS
                 |                         |
                 +------------+------------+
                              |
                       DETECTION ENGINE
                              |
                  +-----------+-----------+
                  |           |           |
               Rules       Baselines   Correlation
                  |           |           |
                  +-----------+-----------+
                              |
                      FINDING MANAGER
                              |
             +----------------+----------------+
             |                |                |
          SQLite           Evidence         Reporting
             |                |                |
             +----------------+----------------+
                              |
                      INCIDENT TIMELINE
```

## 5.3 Module contract

Every module must implement a common interface.

Each module has:

- A manifest.
- A version.
- A description.
- Required operating systems.
- Required permissions.
- Dependencies.
- Execution options.
- Collection logic.
- Normalization logic.
- Detection rules.
- Tests.
- Documentation.

Suggested interface:

```
from typing import Protocol

class SecurityModule(Protocol):
    def describe(self) -> dict:
        ...

    async def run(self, context, options) -> "ModuleResult":
        ...
```

Each module returns a standard `ModuleResult` rather than independently inventing output formats.

### Module manifest

```
id: persistence_hunter
name: PersistenceHunter
version: 1.0.0
description: Investigate macOS persistence mechanisms

platform:
  os: macos
  architectures:
    - arm64
    - x86_64

execution:
  mode: snapshot
  read_only: true
  timeout: 180

permissions:
  root: optional
  full_disk_access: optional

dependencies: []

outputs:
  - observation
  - finding
  - evidence_reference
```

The manifest is descriptive metadata. Permission requirements must also be enforced at runtime.

## 5.4 Shared result contract

Every module must follow this result structure:

```
class ModuleResult:
    module_id: str
    module_version: str
    started_at: str
    completed_at: str
    status: str
    observations: list
    findings: list
    evidence: list
    warnings: list
    errors: list
    collection_gaps: list
    statistics: dict
```

Statuses:

- SUCCESS
- PARTIAL
- FAILED
- SKIPPED
- UNSUPPORTED

A module that cannot inspect a protected resource must return a partial result with a clear collection gap.

It must never silently report success with incomplete coverage.

---

# 6. Data model

Use SQLite for local persistence.

All timestamps should be stored in UTC with original timezone/context retained where needed.

## 6.1 Core entities

### ModuleRun

- run_id
- module_id
- module_version
- host_id
- started_at
- completed_at
- execution_status
- permission_context
- configuration
- collection_gaps
- errors

### Observation

An observation is a collected fact, not necessarily suspicious.

Fields:

- observation_id
- module_id
- source
- timestamp
- object_type
- object_identifier
- attributes
- evidence_reference

### Event

An event represents activity observed at a particular time.

Fields:

- event_id
- timestamp
- event_type
- process_identity
- user_identity
- object_identity
- event_source
- raw_evidence_reference

Process identity should include PID and process start time to account for PID reuse.

### Finding

Fields:

- finding_id
- rule_id
- module_id
- title
- description
- severity
- confidence
- status
- first_seen
- last_seen
- related_observations
- evidence_references
- explanation
- recommended_action
- references

Severity:

- INFO
- LOW
- MEDIUM
- HIGH
- CRITICAL

Confidence:

- LOW
- MEDIUM
- HIGH

Severity and confidence are separate dimensions.

A high-impact finding can have low confidence. A high-confidence finding can have low impact.

Do not represent an arbitrary confidence score as a mathematical probability.

### Evidence

Fields:

- evidence_id
- source
- original_path
- collected_path
- sha256
- size
- collected_at
- collection_method
- tool_version
- metadata
- integrity_status

### IOC

Fields:

- ioc_id
- indicator_type
- indicator_value
- source
- confidence
- first_seen
- last_seen
- expiration
- tags

## 6.2 Database requirements

- SQLite migrations.
- Foreign-key constraints.
- Transactions for collection sessions.
- WAL where appropriate.
- Query indexes.
- Retention configuration.
- Export and backup.
- Integrity validation.
- Data migration tests.

Do not store passwords, tokens, cookies, or authentication secrets in the database.

---

# 7. Detection engineering

This is one of the most important components.

The project must not become a collection of path-based heuristics that generate endless false positives.

## 7.1 Rule format

Use versioned declarative YAML rules.

Example:

```
id: MAC-PERSIST-001
name: LaunchAgent references temporary executable
version: 1

severity: high
confidence: high

scope:
  module: persistence_hunter

conditions:
  all:
    - field: executable.path
      operator: is_under
      value: /tmp
    - field: persistence.enabled
      operator: equals
      value: true

explanation: >
  An enabled persistence item references an executable
  inside a temporary directory.

false_positive_notes:
  - Authorized developer testing environments
  - Known software installers

recommended_actions:
  - Inspect executable signature
  - Verify executable ownership
  - Examine creation timestamps
  - Correlate with process and network evidence
```

Rules must have:

- Unique identifiers.
- Versioning.
- Severity.
- Confidence.
- Data source requirements.
- Conditions.
- Explanation.
- False-positive notes.
- Recommended investigation.
- References.
- Tests.

## 7.2 Detection categories

Build separate rule collections:

```
rules/
├── malware/
├── processes/
├── network/
├── persistence/
├── privacy/
├── accounts/
├── hardening/
├── filesystem/
├── authentication/
├── extensions/
├── ransomware/
└── correlations/
```

## 7.3 False-positive engineering

This is a mandatory requirement.

Implement:

- OS-build-aware Apple component allowlists.
- Signature-aware classification.
- Team ID and signing identifier checks.
- Launchd-domain-aware comparisons.
- Conditional service detection.
- Architecture-aware executable discovery.
- Missing executable classification.
- Known Apple configuration anomalies.
- Software-specific exceptions.
- Analyst-approved suppression.
- Expiring exceptions.
- Rule regression tests.

Never suppress all Apple processes simply because their names begin with `com.apple`.

Likewise, never classify everything unsigned as malicious.

## 7.4 Cross-module correlation examples

### Suspicious persistence

```
New executable
    +
Unsigned signature
    +
New LaunchAgent
    +
Unexpected execution
    =
Elevated investigation priority
```

### Possible spyware

```
Unusual application
    +
Screen Recording permission
    +
Accessibility permission
    +
Unexpected outbound connection
    =
Privacy investigation
```

### Possible ransomware

```
High-frequency file changes
    +
Mass file renaming
    +
Unexpected executable
    +
Backup interference
    =
Ransomware investigation
```

### Suspicious remote access

```
Remote Login enabled
    +
Unexpected SSH key
    +
New administrator account
    +
Unusual successful login
    =
Account compromise investigation
```

These are investigation patterns, not automatic proof of compromise.

---

# 8. Native macOS integration architecture

Do not make the native extension work a prerequisite for the first release.

Start with snapshot-based collection, then add native telemetry as a separate development track.

## 8.1 Snapshot collection layer

Use appropriate macOS interfaces and built-in utilities for:

- Process inventory.
- Network sockets.
- System configuration.
- launchd inventory.
- Local users.
- File metadata.
- Installed applications.
- Security configuration.
- Extension inventory.
- Periodic and scheduled tasks.

Subprocess execution requirements:

- Always use argument arrays.
- Never use `shell=True`.
- Set execution timeouts.
- Limit captured output size.
- Validate executable paths.
- Handle command failures.
- Preserve exit codes.
- Record tool versions.
- Sanitize displayed terminal output.

## 8.2 Security framework integration

Use Apple's Security framework for:

- Code signing validation.
- Signature metadata.
- Signing identity.
- Team ID.
- Certificate information.

Do not rely exclusively on parsing human-readable `codesign` output when native APIs are available.

## 8.3 Endpoint Security integration

Create a separate Swift system extension.

Responsibilities:

- Process execution events.
- Process lifecycle events where available.
- File-related security events.
- Authentication-related events where available.
- Mount events.
- Relevant security configuration changes.
- Event normalization.
- Local event delivery to the Python platform.

Initial mode must be notification-only.

Do not implement blocking or authorization decisions in the first native release.

Important requirements:

- Dedicated entitlement.
- Proper signing.
- System Extension packaging.
- User/MDM approval workflow.
- Installation documentation.
- Failure recovery.
- Event loss monitoring.
- Buffer and backpressure handling.
- Resource usage measurement.

Endpoint Security is a privileged native integration, not an ordinary Python dependency. Apple documents that it uses a system extension and the Endpoint Security entitlement.

## 8.4 Network Extension integration

Treat continuous network inspection as another independent native project.

Potential features:

- DNS proxy.
- Content filtering.
- Network flow visibility.
- Connection policy evaluation.

Do not build a network filter into the snapshot-based NetHunter module.

First demonstrate the exact telemetry available, required entitlements, installation workflow, and performance impact.

## 8.5 Unified Logging

Use OSLogStore where appropriate, with macOS command-line tooling as a fallback.

Provide:

- Time-range queries.
- Process predicates.
- Subsystem predicates.
- Event export.
- Privacy-aware field handling.
- Permission and retention explanations.

## 8.6 File event monitoring

Use FSEvents for directory-change monitoring.

Use Endpoint Security when detailed file-operation telemetry is required.

Do not describe an FSEvents-only implementation as complete file-access auditing.

---

# 9. Project directory structure

Use a modular monorepo.

```
macsoc/
│
├── pyproject.toml
├── README.md
├── LICENSE
├── CONTRIBUTING.md
│
├── apps/
│   ├── workbench/
│   │   ├── app.py
│   │   ├── screens/
│   │   ├── widgets/
│   │   └── keybindings.py
│   │
│   └── launcher/
│       └── main.py
│
├── core/
│   ├── module_manager/
│   ├── execution/
│   ├── permissions/
│   ├── event_bus/
│   ├── normalization/
│   ├── detection/
│   ├── correlation/
│   ├── baselines/
│   ├── threat_intel/
│   ├── findings/
│   ├── evidence/
│   ├── reporting/
│   ├── storage/
│   └── logging/
│
├── modules/
│   ├── system_profiler/
│   ├── proc_hunter/
│   ├── net_hunter/
│   ├── malware_hunter/
│   ├── persistence_hunter/
│   ├── privacy_hunter/
│   ├── hardening_audit/
│   ├── file_hunter/
│   ├── log_hunter/
│   ├── account_hunter/
│   ├── extension_hunter/
│   ├── device_hunter/
│   ├── vuln_hunter/
│   ├── data_guard/
│   ├── forensic_kit/
│   └── browser_hunter/
│
├── native/
│   ├── endpoint_security/
│   ├── network_extension/
│   └── oslog_bridge/
│
├── rules/
│   ├── malware/
│   ├── persistence/
│   ├── process/
│   ├── network/
│   ├── privacy/
│   ├── accounts/
│   ├── hardening/
│   ├── filesystem/
│   ├── ransomware/
│   └── correlations/
│
├── integrations/
│   ├── yara/
│   ├── clamav/
│   ├── virustotal/
│   ├── osquery/
│   ├── santa/
│   └── objective_see/
│
├── schemas/
│   ├── module_manifest.schema.json
│   ├── observation.schema.json
│   ├── event.schema.json
│   ├── finding.schema.json
│   └── evidence.schema.json
│
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── macos/
│   ├── fixtures/
│   ├── regression/
│   ├── permissions/
│   └── performance/
│
├── docs/
│   ├── architecture/
│   ├── modules/
│   ├── detections/
│   ├── permissions/
│   ├── installation/
│   ├── analyst/
│   └── development/
│
└── scripts/
    ├── dev_setup.sh
    ├── test.sh
    ├── lint.sh
    └── build.sh
```

Each module directory should contain:

```
proc_hunter/
├── __init__.py
├── manifest.yaml
├── module.py
├── collector.py
├── normalizer.py
├── detections.py
├── models.py
├── config.yaml
├── tests/
└── README.md
```

Modules may have additional internal files, but must not redefine shared contracts.

---

# 10. Workbench interface

## 10.1 Overview

Show:

- macOS version.
- Hardware architecture.
- Last assessment.
- Security posture.
- High-priority findings.
- Active monitoring status.
- Modules available.
- Modules requiring permissions.

## 10.2 Tools

A searchable module catalog.

Each module should show:

- Name.
- Description.
- Status.
- Last execution.
- Required permissions.
- Output summary.

## 10.3 Findings

Support:

- Search.
- Filtering.
- Sorting.
- Severity.
- Confidence.
- Module source.
- First seen.
- Last seen.
- Investigation status.

## 10.4 Finding details

Display:

- Finding explanation.
- Detection rule.
- Severity.
- Confidence.
- Collected evidence.
- Related processes.
- Related files.
- Related network events.
- Related persistence items.
- Recommended investigation steps.
- External references.

## 10.5 Timeline

Display correlated events chronologically.

Support:

- Time filtering.
- Event source filtering.
- Process filtering.
- User filtering.
- Related event navigation.
- Export.

## 10.6 Evidence

Support:

- Browse evidence.
- Verify hashes.
- View collection metadata.
- Export selected evidence.
- Link evidence to findings.
- Review collection errors.

---

# 11. Permissions and privilege model

This is a foundational architectural requirement.

MacSOC must not request Full Disk Access and root privileges simply because they are convenient.

## Permission levels

### Level 0 — User-level

No elevation required.

Examples:

- Basic system information.
- Current user process inventory where accessible.
- Basic network snapshots.
- Installed application inventory.

### Level 1 — Optional root

Used for specific inspection operations.

Examples:

- System-wide persistence inspection.
- Certain process metadata.
- System configuration inspection.
- Protected system log access where permitted.

### Level 2 — User-granted privacy access

Examples:

- Full Disk Access.
- Some protected log and filesystem artifacts.
- Certain TCC-related investigations.

These must use Apple's consent mechanisms.

### Level 3 — Native system extension

Examples:

- Endpoint Security monitoring.
- Network Extension functionality.

These require dedicated installation, signing, entitlement, and approval workflows.

## Requirements

- Display required permissions before execution.
- Explain why each permission is requested.
- Support reduced-privilege execution.
- Record permission availability.
- Record missing collection capabilities.
- Avoid persistent root services in the MVP.
- Never bypass TCC or system security controls.
- Never silently install an extension.

---

# 12. Data security and privacy

MacSOC itself must be designed as security-sensitive software.

Requirements:

1. Store data locally by default.
2. Do not upload logs automatically.
3. Do not upload files automatically.
4. External threat intelligence must be opt-in.
5. Store API credentials in Keychain.
6. Avoid collecting sensitive browser artifacts by default.
7. Redact secrets and tokens from displayed command output.
8. Set configurable evidence-retention policies.
9. Protect report files with restrictive permissions.
10. Avoid logging private data unnecessarily.
11. Provide an option to securely remove local case data.
12. Record all external enrichment operations.

The project must include a threat model addressing:

- Malicious local files.
- Malformed plist data.
- Malformed Mach-O files.
- Malicious YARA inputs.
- Corrupted database files.
- Malicious module manifests.
- Untrusted third-party integrations.
- Command injection.
- Symlink attacks.
- Race conditions.
- Evidence tampering.
- Privileged helper compromise.

Third-party module code must be treated as executable code, not trusted merely because it is installed in the modules directory.

---

# 13. External tools and integrations

Use integrations when they provide established security functionality.

Do not reimplement an entire mature product merely to have an internal version of it.

| Tool               | Integration purpose                                 |
| ------------------ | --------------------------------------------------- |
| YARA               | Pattern-based file scanning                         |
| ClamAV             | Optional malware signature scanning                 |
| osquery            | Structured endpoint inventory and SQL-based queries |
| Santa              | Optional execution and filesystem telemetry         |
| KnockKnock         | Persistence inventory comparison                    |
| BlockBlock         | Persistence change monitoring                       |
| TaskExplorer       | Process investigation reference/integration         |
| Wireshark / tshark | Network packet analysis                             |
| tcpdump            | Packet capture                                      |
| mac_apt            | Forensic artifact parsing                           |
| VirusTotal         | Opt-in hash reputation                              |
| NVD                | Vulnerability information                           |
| OSV                | Open-source dependency vulnerability information    |

Integration requirements:

- Detect whether the external tool is installed.
- Verify its version.
- Check license compatibility.
- Check output compatibility.
- Handle missing dependencies.
- Never silently execute unknown downloaded binaries.
- Keep integration optional.
- Document the source and limitations of imported findings.

Do not fork or embed third-party software without reviewing licensing and maintenance status.

---

# 14. Implementation roadmap

Development must be incremental.

Do not ask all agents to implement all modules simultaneously before shared interfaces exist.

## Phase 0 — Architecture and foundational contracts

Deliver:

- Product requirements.
- Architecture specification.
- Permission model.
- Module interface.
- Manifest format.
- Database schema.
- Event schema.
- Finding schema.
- Evidence schema.
- Initial test harness.
- Threat model.
- Native API feasibility research.

Acceptance:

- Modules can be registered.
- A sample module can execute.
- Results can be validated.
- Findings can be stored.
- Evidence can be referenced.
- A module can fail without crashing the workbench.

## Phase 1 — Core workbench and snapshot modules

Implement:

1. SystemProfiler.
2. ProcHunter.
3. NetHunter.
4. MalwareHunter.
5. PersistenceHunter.
6. PrivacyHunter.
7. HardeningAudit.
8. LogHunter.

Also implement:

- Module Manager.
- Storage.
- Findings.
- Evidence.
- Basic rules.
- Reporting.
- Workbench TUI.

Acceptance:

- Each tool works independently.
- Modules do not require a complete scan.
- Results follow shared schemas.
- Partial permissions are reported.
- Reports are reproducible.
- The workbench can navigate and inspect findings.

## Phase 2 — Extended investigation

Implement:

9. FileHunter.
10. AccountHunter.
11. ExtensionHunter.
12. DeviceHunter.
13. VulnHunter.
14. BrowserHunter.

Implement:

- Baseline Engine.
- IOC engine.
- External enrichment.
- Expanded detection rules.
- Timeline.
- Cross-module correlation.

Acceptance:

- Related findings can be connected.
- Baseline changes are observable.
- Indicator lookups work with external access disabled.
- Browser collection respects scope and privacy.

## Phase 3 — Behavioral monitoring

Implement:

15. DataGuard.
16. ForensicKit.

Add:

- FSEvents monitoring.
- Event aggregation.
- Process and filesystem correlation.
- Continuous network observation using approved sources.
- Local monitoring lifecycle.
- Event persistence and recovery.

Acceptance:

- Monitoring can start and stop cleanly.
- Event loss is detectable.
- The system handles restarts.
- Monitoring does not cause excessive resource use.
- Collected forensic evidence can be integrity-verified.

## Phase 4 — Native Endpoint Security

Build the Swift system extension.

Start with notification-only collection.

Implement:

- Native event collection.
- Process execution telemetry.
- File event telemetry.
- Event normalization.
- Python/native communication.
- Installation and uninstall process.
- Signing and entitlement workflow.
- System Extension approval documentation.
- Upgrade and rollback.

Acceptance:

- Extension installs correctly on supported Macs.
- Events reach the local event engine.
- Queue pressure is handled.
- Extension failure does not destabilize macOS.
- Uninstalling restores the previous state.
- No blocking behavior exists in this phase.

## Phase 5 — Advanced SOC features

Add:

- Advanced rule correlations.
- Improved baseline learning.
- Alert lifecycle.
- Case management.
- Extended IOC sources.
- Rule updates.
- SIEM export.
- Optional central collector integration.
- Fleet-management research.
- Advanced reporting.

Endpoint response and automatic remediation should only be considered after a separate safety and authorization design.

---

# 15. Builder-agent work allocation

The project should use parallel builder agents, but dependencies must be controlled.

## Agent 0 — Technical Architect / Integration Lead

**Responsibility:** Own the architecture and ensure all agents implement compatible components.

Tasks:

- Define project conventions.
- Freeze shared contracts.
- Define module manifest.
- Define schemas.
- Define package boundaries.
- Approve interface changes.
- Review module integration.
- Maintain architecture decision records.
- Control merges and compatibility.

Deliverables:

- `ARCHITECTURE.md`
- `CONTRIBUTING.md`
- `schemas/`
- Architecture decision records.
- Integration tests.

This agent does not implement every module.

## Agent 1 — Core Platform

**Responsibility:** Implement shared infrastructure.

Tasks:

- Module Manager.
- Module discovery.
- Execution engine.
- Permission context.
- Event bus.
- Normalization.
- SQLite storage.
- Finding manager.
- Evidence manager.
- Reporting interfaces.

Deliverables:

- `core/`
- Database migrations.
- Core unit tests.
- Example module.

Dependency: Agent 0 must freeze the interfaces first.

## Agent 2 — Workbench UI

**Responsibility:** Build the keyboard-driven TUI.

Tasks:

- Application shell.
- Overview.
- Module catalog.
- Module execution controls.
- Findings view.
- Finding detail screen.
- Timeline screen.
- Evidence screen.
- Reports view.
- Search and filtering.

Deliverables:

- `apps/workbench/`
- Keyboard navigation documentation.
- UI tests.
- Accessibility considerations.

The UI should consume shared APIs. It must not directly implement security collection.

## Agent 3 — Process and Persistence

**Modules:**

- ProcHunter.
- PersistenceHunter.
- AccountHunter.

Tasks:

- Process inventory.
- Process relationship collection.
- Signature inspection.
- launchd collection.
- Cron and `at` collection.
- Login-item inspection.
- Account investigation.
- Domain-aware persistence rules.
- Regression tests for Apple false positives.

Deliverables:

- Three independent modules.
- Detection rules.
- Fixtures.
- Module documentation.

## Agent 4 — Network and Event Investigation

**Modules:**

- NetHunter.
- LogHunter.
- DeviceHunter.

Tasks:

- Socket collection.
- Network interface inventory.
- DNS and proxy configuration.
- Connection attribution.
- Unified Log collection.
- Authentication and network event parsing.
- USB and Bluetooth inventory.
- Timeline event normalization.

Deliverables:

- Three modules.
- Event schemas and adapters.
- Tests using synthetic fixtures.

## Agent 5 — Malware and Filesystem Security

**Modules:**

- MalwareHunter.
- FileHunter.
- BrowserHunter.

Tasks:

- File hashing.
- Mach-O inspection.
- Code-signature metadata.
- YARA integration.
- Quarantine metadata.
- Suspicious file detection.
- Application bundle analysis.
- Browser extension discovery.
- Native messaging host inspection.

Deliverables:

- Three modules.
- Detection rules.
- Integration tests.
- Sample findings.

## Agent 6 — Security Configuration and Privacy

**Modules:**

- SystemProfiler.
- PrivacyHunter.
- HardeningAudit.
- ExtensionHunter.

Tasks:

- Hardware and OS inventory.
- System security configuration.
- TCC-related investigation.
- System extension inventory.
- MDM/profile inspection.
- Permission availability model.
- Security posture assessment.

Deliverables:

- Four modules.
- Hardening rules.
- Permission matrix.
- Version-specific fixtures.

## Agent 7 — Vulnerability and Intelligence

**Modules:**

- VulnHunter.
- Threat Intelligence.
- Baseline Engine.

Tasks:

- Software inventory normalization.
- Version matching.
- CVE ingestion.
- OSV integration.
- Hash reputation.
- IOC storage.
- Threat indicator matching.
- Baseline comparison.
- External data freshness.

Deliverables:

- VulnHunter.
- IOC engine.
- Baseline engine.
- Feed integration tests.

## Agent 8 — DFIR and Monitoring

**Modules:**

- ForensicKit.
- DataGuard.

Tasks:

- Evidence manifests.
- Evidence hashing.
- Artifact collection profiles.
- Timeline generation.
- Retention.
- FSEvents integration.
- Behavior monitoring.
- Ransomware-related heuristics.
- Collection integrity.

Deliverables:

- DFIR module.
- DataGuard module.
- Evidence tests.
- Sample forensic packages.

## Agent 9 — Native macOS Engineering

**Responsibility:** Native Swift components.

Tasks:

- Endpoint Security prototype.
- Event normalization.
- Swift/Python communication.
- System Extension packaging.
- Entitlements.
- Signing.
- Installation workflow.
- Native logging bridge.
- Network Extension feasibility prototype.

Deliverables:

- Native Swift project.
- API documentation.
- Permission requirements.
- Installation documentation.
- macOS hardware testing.

This agent must not block the initial Python-only MVP.

## Agent 10 — QA and Security Engineering

**Responsibility:** Validate the entire product.

Tasks:

- Unit testing.
- Integration tests.
- macOS compatibility tests.
- Permission tests.
- False-positive regression tests.
- Malformed input tests.
- Performance tests.
- SQLite integrity tests.
- Package security tests.
- Threat model review.
- Release validation.

Deliverables:

- Test suites.
- Security review.
- Compatibility report.
- Release checklist.
- Known limitations register.

---

# 16. Parallel development rules

To avoid integration problems:

1. Agent 0 defines schemas before module agents begin implementing production code.
2. Core contracts must remain stable within a development iteration.
3. No module may invent its own finding structure.
4. UI agents consume core APIs rather than importing internal collector functions.
5. Module agents own their module tests and documentation.
6. Native integrations are separate from snapshot implementations.
7. All detection rules must have regression fixtures.
8. Every agent must identify required permissions.
9. No agent may introduce automatic destructive behavior without an explicit architecture decision.
10. Integration changes must be reviewed by Agent 0.

Agents should use feature branches and deliver independently mergeable work.

When using parallel agents, assign exact directories and files to avoid concurrent modifications to shared components.

---

# 17. Testing strategy

## Unit tests

Test:

- Parsers.
- Plist collection.
- Launchd-domain classification.
- Process metadata.
- Signature result normalization.
- Network result parsing.
- Rule evaluation.
- Confidence and severity.
- Hashing.
- Evidence manifest generation.
- Version comparison.

## Fixture-based tests

Build synthetic fixtures for:

- Legitimate Apple launchd jobs.
- Multiple jobs with similar labels.
- Duplicate labels in the same domain.
- Third-party LaunchAgents.
- Missing binaries.
- Conditional executables.
- Disabled services.
- Temporary executable paths.
- Signed and unsigned binaries.
- Malformed plist files.
- Unexpected permission grants.
- Suspicious network destinations.
- Unexpected administrator accounts.
- Malicious-looking but benign files.

Never rely only on the developer's current Mac as a test dataset.

## Integration tests

Verify that:

- A module loads.
- Its manifest validates.
- It executes.
- It emits observations.
- Findings are stored.
- Evidence references are resolved.
- Reports are generated.
- Errors are handled.
- Partial collection is preserved.

## Security tests

Test:

- Command injection.
- Path traversal.
- Symlink traversal.
- Malformed input files.
- Invalid plist structures.
- YARA rule failures.
- Oversized output.
- Timeouts.
- Database corruption.
- Untrusted manifests.
- External service failure.
- Privilege-boundary violations.

## Compatibility testing

Test:

- Apple Silicon.
- Intel where supported.
- Native arm64 processes.
- x86_64 processes.
- Universal binaries.
- Rosetta environments.
- Different macOS releases within the supported matrix.

Maintain an explicit tested-versus-supported matrix.

---

# 18. Performance and reliability requirements

The following are initial engineering targets, to be measured and refined:

- Snapshot modules must not block the TUI.
- Long-running modules must expose progress.
- Every subprocess needs a timeout.
- Collection failures must not crash other modules.
- Database writes must be transactional.
- Continuous event ingestion must use bounded queues.
- Log output must be size-limited.
- Event loss must be reported.
- The application must support cancellation.
- CPU, RAM, disk and event-volume usage must be measurable.

For the native monitoring phase, establish separate resource budgets through real hardware benchmarks.

Do not promise complete system visibility from any single API.

---

# 19. Security and operational requirements

## Read-only default

All first-release modules are read-only.

No automatic:

- Process termination.
- File deletion.
- File quarantine.
- LaunchAgent unloading.
- LaunchDaemon unloading.
- Account disabling.
- Firewall modification.
- Permission modification.
- Network filtering.
- Application blocking.

## Future response architecture

Response functionality should be a separate module with:

- Explicit action preview.
- User authorization.
- Evidence preservation.
- Reversible actions where possible.
- Action logging.
- Post-action verification.
- Rollback guidance.

## Audit trail

Record:

- Module execution.
- Configuration.
- Permission context.
- External lookups.
- Evidence collection.
- Analyst decisions.
- Suppression changes.
- Export actions.

The audit trail should be locally protected and exportable.

---

# 20. Deliverables expected from the builder team

The project is not complete when source code exists.

Required deliverables:

1. Working Python package.
2. Independent security modules.
3. Functional TUI workbench.
4. Shared result schemas.
5. Module manifests.
6. SQLite storage and migrations.
7. Detection rule engine.
8. Initial rule repository.
9. Evidence manager.
10. Timeline generator.
11. Reporting engine.
12. Threat intelligence integration interfaces.
13. Baseline comparison.
14. Integration tests.
15. Regression tests.
16. macOS hardware test results.
17. Permission documentation.
18. Installation instructions.
19. Uninstallation instructions.
20. Security and threat model.
21. Developer guide.
22. Analyst guide.
23. Known limitations documentation.
24. Release packaging.

---

# 21. Definition of Done

A module is complete only when:

- It has a manifest.
- It can be launched independently.
- It uses the shared module interface.
- It has configurable options.
- It identifies its permission requirements.
- It has a collector.
- It has normalizers.
- It emits standardized observations.
- It emits evidence-backed findings.
- It has tests.
- It has regression fixtures.
- It handles unavailable permissions.
- It handles missing tools.
- It has user documentation.
- It has sample output.
- It does not perform unauthorized modifications.

The overall product is ready for its first release when:

- The workbench launches reliably.
- All first-release modules work independently.
- Findings can be inspected.
- Evidence can be verified.
- Reports can be exported.
- Modules do not require unnecessary elevation.
- The detection engine correlates selected cross-module findings.
- Regression tests pass.
- The supported macOS matrix is documented.
- No unresolved critical security defects remain.

---

# 22. Product milestones

## Milestone A — Foundation

- Architecture frozen.
- Module contracts stable.
- Database operational.
- Example module operational.
- TUI skeleton operational.

## Milestone B — First usable workbench

- SystemProfiler.
- ProcHunter.
- NetHunter.
- MalwareHunter.
- PersistenceHunter.
- PrivacyHunter.
- HardeningAudit.
- LogHunter.

## Milestone C — Investigation suite

- Remaining snapshot modules.
- Detection rules.
- Baselines.
- Threat intelligence.
- Timeline.
- Evidence management.

## Milestone D — Advanced monitoring

- DataGuard.
- FSEvents.
- Endpoint Security notification-only integration.
- Continuous telemetry.
- Monitoring lifecycle.

## Milestone E — Professional release

- Full regression suite.
- Packaging.
- Documentation.
- Native component signing and installation.
- Security review.
- Compatibility report.
- Release artifacts.

---

# 23. Initial development priorities

Do not spread engineering effort equally across every module.

The first useful release should prioritize:

1. PersistenceHunter.
2. ProcHunter.
3. NetHunter.
4. MalwareHunter.
5. LogHunter.
6. PrivacyHunter.
7. HardeningAudit.
8. SystemProfiler.

These eight modules form a useful first-line macOS investigation platform.

After they are stable, extend toward deeper forensic analysis, behavioral monitoring, native event collection, and SOC correlation.

---

# 24. Final builder-agent instructions

Build MacSOC as an extensible modular security workbench, not as a monolithic system scanner.

Prioritize a stable shared architecture before parallel module implementation.

Every investigation tool must be independently executable, independently testable, and able to return evidence-backed results through the common contract.

The workbench is responsible for presenting and coordinating tools. It must not absorb their internal security logic.

Python handles the main application, modules, orchestration, rules, normalization, reporting, and integration.

Swift handles native macOS capabilities that cannot be implemented reliably through ordinary command execution.

Use Apple's official security APIs wherever appropriate. Respect macOS privacy controls, entitlements, signing requirements, and system extension approval.

Start with snapshot collection and read-only investigation. Add continuous telemetry only after the corresponding native component has passed its own security, reliability, and performance validation.

Do not add features merely to increase the module count. Every tool must solve a clear investigation problem and produce actionable evidence.

The final objective is a professional macOS Blue Team workbench in which an analyst can independently investigate processes, malware, network activity, persistence, permissions, authentication, system integrity, filesystem activity, and forensic artifacts—and then correlate those results into a coherent incident investigation.

**Build the platform first. Build independent tools on top of it. Build SOC intelligence across all of them.**

## **Technical references for the builders**

These are important implementation references, not merely optional reading:

| Area                  | Official reference                                                                                                                       |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| Endpoint Security     | [Apple Endpoint Security](https://developer.apple.com/documentation/EndpointSecurity?utm_source=chatgpt.com)                             |
| System Extensions     | [System Extensions and entitlements](https://developer.apple.com/documentation/bundleresources/system-extensions?utm_source=chatgpt.com) |
| Network monitoring    | [Network Extension](https://developer.apple.com/documentation/networkextension?utm_source=chatgpt.com)                                   |
| Unified Logs          | [OSLogStore](https://developer.apple.com/documentation/oslog/oslogstore?utm_source=chatgpt.com)                                          |
| Filesystem monitoring | [FSEvents](https://developer.apple.com/documentation/coreservices/file_system_events?utm_source=chatgpt.com)                             |
| Code signing          | [Security framework code signing](https://developer.apple.com/documentation/security/code-signing-services?utm_source=chatgpt.com)       |
| Santa                 | [North Pole Security Santa](https://github.com/northpolesec/santa?utm_source=chatgpt.com)                                                |

A key architectural constraint: Endpoint Security requires a properly entitled native system extension, and Network Extension has its own platform and entitlement requirements. These must be treated as separate engineering projects, not ordinary Python modules.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://developer.apple.com\&sz=32)

Apple Developer Documentation+3



Santa is also worth studying as a reference for mature macOS event collection, although MacSOC should remain independently modular. The North Pole Security fork is actively maintained; Google's original repository points users toward it.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://github.com\&sz=32)

GitHub+1



**My strongest recommendation for your builder agents:** Give Agent 0 the architecture and shared contracts first. Once those are stable, let the other agents build their assigned modules in parallel. Otherwise, you'll end up with 15 separate implementations that cannot communicate or share findings properly.