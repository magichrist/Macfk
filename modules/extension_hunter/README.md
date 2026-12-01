# ExtensionHunter

System and kernel extension inventory (First.md Module 11). Read-only:
extensions are never installed, unloaded, approved, or modified.

## Purpose

Inventory software components that extend macOS capabilities and verify their
publishers.

## Features

- System extension inventory via `systemextensionsctl list`
- DriverKit (driver extensions) and Network Extension classification from
  `systemextensionsctl` sections
- Kernel extension inventory via `kextstat`
- Publisher verification: Team ID, signing status, authorities via `codesign`
- Activation/approval state from `systemextensionsctl`
- Security software components, VPN and content-filter extensions (observed,
  typed, not classified as good or bad)
- Unsigned or unknown-publisher extensions flagged as findings — never treated
  as established fact

## Permissions

| Permission | Level | Reason | Reduced-privilege behavior |
|------------|-------|--------|----------------------------|
| root | optional | Reads extension directories under `/Library/SystemExtensions` | Extension signing inspection skipped where bundles are unreadable; reported as gaps/errors |
| full_disk_access | optional | Reads extension bundles in protected locations | Those bundles are skipped and reported as collection gaps |

Every unavailable resource is a collection gap with a reason — never a clean
bill of health.

## Detection rules

Finding logic in `detections.py` (YAML rules via the shared detection engine
plus Python cross-checks):

- `EXT-PY-001` — unsigned third-party extension (MEDIUM): finding, not fact
- `EXT-PY-002` — third-party kernel extension loaded (INFO): requires explicit
  user approval

Apple-signed extensions are allowlisted. `trusted_teams` in `config.yaml`
(or run options) suppresses Team ID findings for known publishers.

## Sample output

```json
{
  "module_id": "extension_hunter",
  "status": "SUCCESS",
  "statistics": {
    "system_extensions": 4,
    "kernel_extensions": 42,
    "findings": 1,
    "collection_gaps": 0
  },
  "findings": [
    {
      "rule_id": "EXT-PY-001",
      "severity": "MEDIUM",
      "confidence": "MEDIUM",
      "title": "Unsigned third-party extension",
      "explanation": "Extension cn.wch.CH34xVCPDriver (driver_extension) is not code-signed or its signature could not be verified. This is a finding, not a fact of compromise."
    }
  ],
  "collection_gaps": []
}
```

## Limitations

- Extension bundle paths are discovered under `/Library/SystemExtensions`; bundles
  elsewhere are not inspected for signing.
- Extension history is not available from a read-only snapshot source.
- Continuous system-extension activity is not enumerated here.
