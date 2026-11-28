# BrowserHunter

Browser security and browser-related compromise investigation
(First.md Module 16). Read-only: files are never modified, quarantined, or
deleted.

## Purpose

Inventory a macOS host's browser attack surface: installed browsers and
versions, extensions and add-ons (IDs, permissions, publishers), native
messaging hosts, managed policies, download/quarantine metadata, startup
configuration, and browser-related persistence.

## Privacy (mandatory)

Browser history, cookies, and authentication databases are sensitive.

- **Default scope collects no browsing data.** History, cookies, and auth
  databases are never enumerated and never read by default.
- **Explicit forensic profile only.** `include_forensic_profile: true` adds
  stat-only metadata (path, kind, size, modified time) for known sensitive
  database locations. Contents are **never** read or copied.
- Use the `scope` option to select exactly which surface areas to inventory.

## Features

- Installed browser enumeration (Applications folders) with versions from
  `Info.plist`
- Extensions and add-ons: identifiers, names, versions, permissions
- Native messaging host inventory
- Browser policy inspection (managed preferences plists)
- Download metadata with quarantine attributes (`xattr` / `mdls`, read-only)
- Suspicious browser startup configuration
- Browser-related persistence (launchd items referencing browser executables)

## Permissions

| Permission | Level | Reason |
|------------|-------|--------|
| root | optional | Needed to read system-level preferences and LaunchDaemons |
| full_disk_access | optional | Needed to read some Application Support folders |

Both are optional. Without them, protected paths are skipped and the module
reports `PARTIAL` rather than failing.

## Detection rules

Browser detection rules are not yet defined (the `rules/browser/` directory is
intentionally empty). BrowserHunter emits observations; findings are produced
when rules are added. No executable code is ever loaded from rule files.

## Sample output

```json
{
  "module_id": "browser_hunter",
  "status": "SUCCESS",
  "statistics": {
    "browsers": 2,
    "extensions": 3,
    "native_messaging_hosts": 1,
    "policies": 4,
    "downloads": 2,
    "findings": 0
  },
  "findings": [],
  "collection_gaps": []
}
```

## Limitations

- Snapshot-based: no continuous browser monitoring.
- Firefox extensions packaged as XPI archives are not parsed (manifests only).
- Safari extensions are now app extensions; enumeration is best-effort.
- No quarantine, deletion, or any other system modification.
- External reputation lookups are not performed by this module (agent-07 owns
  threat-intel; hash-only, opt-in).
