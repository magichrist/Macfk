# VulnHunter

Software inventory and vulnerability assessment (MacSOC Module 13). Owned by
agent-07 (Vulnerability, Threat Intelligence and Baselines).

## Purpose

Collect installed application, browser, package, Homebrew, and developer
dependency inventory; match versions against advisories (NVD, OSV, vendor
security advisories, Homebrew metadata) in a vendor-aware way; match local
threat indicators; and compare system state against a scoped baseline.

## Key behaviors (domain rules)

- External lookups are **opt-in** and **hash-only by default**; files are never
  auto-uploaded.
- Version matching is **vendor-aware**: an older-looking version is **not**
  assumed vulnerable. A version is affected only when it falls inside an
  advisory's affected range for the same vendor (and product).
- No secrets are stored in SQLite. API credentials belong in the macOS Keychain.
- Every external enrichment is logged.
- Baselines are scoped to OS build, hardware, user, and configuration — a single
  machine's baseline is never assumed universal.

## Inputs / outputs

Collects (read-only, best-effort):

- Installed applications (Info.plist versions)
- Browser versions
- pip packages
- Homebrew formulae
- Developer dependencies (manifest scans)
- Vulnerable libraries

Returns a standard `ModuleResult`: observations, findings, collection gaps, and
statistics. Partial results with explicit gaps are returned when collection is
incomplete; never silent success with incomplete coverage.

## Configuration

See `config.yaml`. Feeds (`nvd`, `osv`, `vendor_advisories`, `homebrew_metadata`)
are disabled by default and must be explicitly enabled.

## Tests

Run only this module's tests:

```
python -m pytest modules/vuln_hunter/tests -q
```

All fixtures are synthetic; no live network or live-host dependency.
