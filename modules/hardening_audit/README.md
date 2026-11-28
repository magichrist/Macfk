# HardeningAudit

macOS security configuration audit (First.md Module 07). Read-only: nothing is
changed on the system.

## Purpose

Evaluate security configuration against a configurable, compliance-style
profile and emit a compliance-style checklist with recommendations.

## Features

- System Integrity Protection (`csrutil status`)
- FileVault (`fdesetup status`)
- Gatekeeper (`spctl --status`)
- Firewall state (`socketfilterfw --getglobalstate`)
- Secure Boot (`csrutil secure-boot status`, where observable)
- Automatic software updates
- Remote Login / Remote Management
- Guest account
- Configuration profiles and MDM enrollment (`profiles`)
- Collection-capability report with explicit gaps

## Custom profiles (not one hardcoded policy)

Checks are selected from `config.yaml`, which defines named profiles:

- `default` — SIP, FileVault, Gatekeeper, Firewall, automatic updates, Remote
  Login, guest account, Secure Boot, plus MDM and profiles
- `minimal` — SIP and FileVault only
- `strict` — all observable checks

Two different profiles produce different results. Select with
`options = {"profile": "minimal"}`. MDM/profile collection can be toggled per
profile or per run.

## Permissions

| Permission | Level | Reason | Reduced-privilege behavior |
|------------|-------|--------|----------------------------|
| root | optional | `csrutil secure-boot`, `fdesetup`, and `profiles` need root for full output | Each unavailable check is a collection gap; module returns `PARTIAL` |
| full_disk_access | optional | May be needed for some protected configuration locations | Those locations are reported as gaps |

Missing tools or permissions are reported as incomplete — never as "secure".

## Detection rules

Versioned declarative YAML rules under `rules/hardening/` (`HARD-001`…`HARD-008`):

- SIP disabled, FileVault off, Gatekeeper disabled, Firewall disabled,
  Remote Login enabled, Guest account enabled, automatic updates disabled,
  Secure Boot not enabled

Each rule matches only when a check ran and returned a definitive disabled/insecure
state; `enabled == None` (check unavailable) produces no finding.

## Sample output

```json
{
  "module_id": "hardening_audit",
  "status": "PARTIAL",
  "statistics": {
    "checks": 8,
    "findings": 3,
    "collection_gaps": 1,
    "profile": "default"
  },
  "findings": [
    {
      "rule_id": "HARD-001",
      "severity": "HIGH",
      "confidence": "HIGH",
      "title": "System Integrity Protection is disabled",
      "explanation": "System Integrity Protection (SIP) is disabled, weakening protection of system files and processes even for root."
    }
  ],
  "collection_gaps": [
    {
      "resource": "hardening_check:secure_boot",
      "reason": "csrutil secure-boot failed",
      "required_permission": "root"
    }
  ]
}
```

## Limitations

- Secure Boot is only observable on Apple Silicon and T2-based Intel Macs.
- Snapshot-only assessment; no continuous compliance monitoring.
- MDM policies are read, not interpreted for compliance beyond enrollment state.
