# PrivacyHunter

Transparency, Consent, and Control (TCC) permission audit (First.md Module 06).
Read-only: the TCC database is opened read-only and no permission is ever
modified.

## Purpose

Audit which applications hold which privacy permissions and flag suspicious
grants.

## Features

- TCC permission assessment from the user and system TCC databases
- Full Disk Access, Accessibility, Input Monitoring, Screen Recording,
  Microphone, Camera, Location, Contacts, Calendars, Automation/AppleEvents
- Application identity via `codesign -d -v` (Team ID, signing identifier,
  authorities, ad-hoc, Apple-signed classification)
- Suspicious permission combinations (Accessibility + Screen Recording on one
  non-Apple application)
- Recently modified sensitive permissions
- Read-only TCC access: never bypasses TCC, never silently changes permissions

## Permissions

| Permission | Level | Reason | Reduced-privilege behavior |
|------------|-------|--------|----------------------------|
| root | optional | Needed to read the system TCC database (`/Library/.../TCC.db`) | Only the user TCC database is inspected; the system database is a collection gap |
| full_disk_access | optional | Needed to read TCC databases of other users and protected locations | Other users' TCC data is reported as a collection gap |

Without Full Disk Access the module reports `PARTIAL` with collection gaps — it
never pretends the system is fully audited.

## Detection rules

Versioned declarative YAML rules under `rules/privacy/`:

- `MAC-PRIV-001` — unsigned application with Accessibility access
- `MAC-PRIV-002` — unsigned application with Full Disk Access
- `MAC-PRIV-003` — sensitive permission granted to a non-Apple application

Plus Python cross-checks (`MAC-PRIV-PY-001` Accessibility + Screen Recording
combination; `MAC-PRIV-PY-002` recently changed sensitive permission). An
Apple-signed or denied permission is not treated as a finding by itself.

## Sample output

```json
{
  "module_id": "privacy_hunter",
  "status": "PARTIAL",
  "statistics": {
    "tcc_entries": 47,
    "apps_inspected": 112,
    "findings": 2,
    "collection_gaps": 1
  },
  "findings": [
    {
      "rule_id": "MAC-PRIV-PY-001",
      "severity": "MEDIUM",
      "confidence": "MEDIUM",
      "title": "Application holds Accessibility and Screen Recording",
      "explanation": "One application has both Accessibility and Screen Recording permission, a combination frequently abused by spyware."
    }
  ],
  "collection_gaps": [
    {
      "resource": "tcc_database",
      "reason": "TCC database exists but could not be read",
      "required_permission": "full_disk_access"
    }
  ]
}
```

## Limitations

- TCC is read directly from the SQLite database; no TCC event stream.
- Denied permissions are recorded as observations, not findings.
- Application identity requires `codesign`; unsigned apps are unsigned, not
  malicious.
