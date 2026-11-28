# MacSOC Permissions Master Matrix

**Owner:** agent-10 (QA and Security Engineering)
**Permission model source:** `core.permissions.context` (agent-01, implemented;
read-only for agent-10). Fed by agent-06's module-level permission declarations.
**Describes:** implemented behavior only.

## 1. Permission levels (First.md §11, core/permissions/context.py)

| Level | Meaning | Examples |
|-------|---------|----------|
| 0 | User-level, no elevation | None declared, or `unavailable` |
| 1 | Optional root | `root: optional` |
| 2 | User-granted privacy access | `full_disk_access`, `tcc:*` |
| 3 | Native system extension | `entitlement:*` |

## 2. Level mapping (permission_level)

| Permission name | Level | Notes |
|-----------------|-------|-------|
| `root` | 1 | Optional root elevation |
| `full_disk_access` | 2 | User-granted privacy access |
| `tcc:*` | 2 | Any TCC service (e.g. `tcc:ScreenRecording`) |
| `entitlement:*` | 3 | Native system extension entitlement |
| anything else | 0 | Default user-level |

## 3. Manifest permission declaration

Each module `manifest.yaml` declares:

```yaml
permissions:
  root: required            # required | optional | unavailable
  full_disk_access: optional
  tcc: []
  entitlements: []
  notes: >
    Human-readable description of why each permission is needed.
```

- `required`: the module needs this permission; if unavailable, the module
  reports `PARTIAL` with a `collection_gap`.
- `optional`: the module can run without it; some data may be missing.
- `unavailable`: treated as not needed (Level 0); not reported as missing.

## 4. Runtime enforcement

`PermissionContext` records availability explicitly (never implicitly) and
exposes:

- `is_available(permission)` — whether a permission is currently granted.
- `can_proceed(manifest)` — `(ok, missing_required_permissions)`.
- `missing_required(manifest)` — declared `required` permissions currently
  unavailable.
- `gap_for(resource, reason, required_permission)` — builds a `CollectionGap`.

Missing required permissions produce `PARTIAL` with an explicit
`collection_gap` — never silent success with incomplete coverage.

## 5. Module-level declarations (reference)

Module agents declare per-module permissions in `modules/<name>/manifest.yaml`.
This matrix is fed by agent-06's module-level declarations and must be kept in
sync with each module's manifest. Example (`proc_hunter`):

| Module | root | full_disk_access | tcc | entitlements |
|--------|------|------------------|-----|--------------|
| proc_hunter | optional | optional | [] | [] |

## 6. Security boundaries

- MacSOC never escalates privileges automatically.
- No passwords, tokens, cookies, or auth secrets are stored; credentials belong
  in macOS Keychain.
- A module that cannot inspect a protected resource returns `PARTIAL` with an
  explicit `collection_gap` — never silent success with incomplete coverage.
