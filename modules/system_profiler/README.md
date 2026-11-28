# SystemProfiler

System inventory and security posture discovery (First.md Module 01). Read-only:
the system is never modified.

## Purpose

Independently collect a complete system profile: hardware, OS, architecture,
storage, applications, packages, users/groups, services, extensions, profiles,
and a security posture snapshot.

## Features

- Hardware inventory: chip, physical/logical CPUs, memory
- CPU/GPU: processor brand string, display chipset models via `system_profiler`
- Architecture: `arm64` / `x86_64` via `uname -m`; Rosetta 2 translation state
- RAM and storage inventory
- macOS version and build via `sw_vers`; kernel release via `uname -r`
- Installed applications from `/Applications` and `~/Applications` (Info.plist)
- Package inventory via `pkgutil --pkgs`
- Local users, groups, and administrator accounts via `dscl`
- Launchd services via `launchctl list`
- System extensions via `systemextensionsctl list`
- Kernel extensions via `kextstat`
- Configuration profiles and MDM enrollment via `profiles`
- Security posture snapshot: SIP, FileVault, Gatekeeper, Firewall, Secure Boot,
  automatic software updates, Remote Login
- Security software inventory (applications whose names suggest security tools;
  observed only, never interpreted as proof of protection)
- Collection-capability report: statistics, errors, and collection gaps

## Permissions

| Permission | Level | Reason | Reduced-privilege behavior |
|------------|-------|--------|----------------------------|
| root | optional | `kextstat`, `dscl`, `profiles`, and some posture tools return more data with root | Runs without root; each unavailable check is recorded as a collection gap and the module returns `PARTIAL` |
| full_disk_access | optional | Reads application bundles and profile data in protected locations | Protected paths are skipped and reported as collection gaps |

Every check that cannot run is reported as a collection gap with an explicit
reason — never as "secure" or "passing".

## Detection rules

Versioned declarative YAML rules scoped to `system_profiler` live under
`rules/hardening/` (shared rules directory owned by agent-06):

- `MAC-SYSPROF-001` — Rosetta 2 translation is active (INFO)

Findings are observations-backed; an unavailable check (`enabled == None`)
never matches a rule, so incomplete collection is never mistaken for a secure
state.

## Sample output

```json
{
  "module_id": "system_profiler",
  "status": "PARTIAL",
  "statistics": {
    "observations": 24,
    "findings": 1,
    "applications": 120,
    "packages": 145,
    "services": 180,
    "extensions": 4,
    "posture_checks": 7,
    "collection_gaps": 1,
    "architecture": "arm64"
  },
  "findings": [
    {
      "rule_id": "MAC-SYSPROF-001",
      "severity": "INFO",
      "confidence": "HIGH",
      "title": "Rosetta 2 translation is active",
      "explanation": "The system is executing x86_64 binaries under Rosetta 2 translation on Apple Silicon."
    }
  ],
  "collection_gaps": [
    {
      "resource": "system_profiler:posture:filevault",
      "reason": "fdesetup failed",
      "required_permission": "root"
    }
  ]
}
```

## Limitations

- Snapshot-only: no continuous inventory monitoring.
- `system_profiler SPDisplaysDataType` is slow and is reported as a gap when it
  times out.
- Architecture detection is reported for `arm64` and `x86_64`; other values are
  passed through as-is.
- Unsigned applications are listed without any malware classification.
