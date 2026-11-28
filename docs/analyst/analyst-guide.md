# MacSOC Analyst Guide

**Owner:** agent-10 (QA and Security Engineering)
**Describes:** implemented behavior only — findings, evidence, reports, and how to
run an investigation. Does not describe aspirational or unimplemented features.

## 1. Overview

MacSOC is a modular, local-first macOS blue-team / DFIR workbench. Each
investigation area is its own module (processes, persistence, accounts, network,
filesystem, malware, browser, privacy, extensions, system profiler, forensics,
data guard, vulnerability). Modules run independently — opening one does not
require a full system scan.

## 2. Execution model

Every module implements the shared `SecurityModule` contract:

- `describe()` — static module metadata (id, name, version, platform,
  permissions, outputs).
- `run(context, options) -> ModuleResult` — executes the module and returns a
  schema-valid `ModuleResult`.

A module result contains:

- `observations` — collected facts, not necessarily suspicious.
- `findings` — evidence-backed detections produced by rules.
- `evidence` — collected artifacts (SHA-256 hash references only; file content
  is never stored).
- `collection_gaps` — resources that could not be fully inspected, with the
  required permission.
- `warnings` / `errors` — non-fatal and fatal issues, recorded, never crashing
  the workbench.
- `status` — `SUCCESS`, `PARTIAL`, `FAILED`, `SKIPPED`, or `UNSUPPORTED`.

## 3. Permissions and partial collection

Modules declare their permission needs in `manifest.yaml` (`root`,
`full_disk_access`, `tcc`, `entitlements`, each `required`/`optional`/`unavailable`).

- A module never fails silently when a permission is missing. Missing required
  permissions produce a `PARTIAL` result with an explicit `collection_gap`
  naming the resource and the permission that would close it.
- Permissions are Level 0–3: Level 0 user-level, Level 1 optional root, Level 2
  user-granted privacy access (Full Disk Access, TCC), Level 3 native system
  extension.
- A permission declared `unavailable` is treated as not needed (Level 0).

See `docs/permissions/permissions-matrix.md` for the master matrix.

## 4. Findings and evidence

- Findings are produced by declarative YAML detection rules (versioned; no
  executable Python in rule files). Each finding carries `severity`
  (INFO/LOW/MEDIUM/HIGH/CRITICAL) and `confidence` (LOW/MEDIUM/HIGH) — separate
  dimensions; confidence is not a probability.
- Findings reference observations (`related_observations`) and evidence
  (`evidence_references`). Evidence records store SHA-256 hashes and original
  paths only — never passwords, tokens, cookies, or auth secrets.
- Evidence integrity is tracked (`verified`/`missing`/`tampered`/`unverified`).

## 5. Reports

The reporting engine generates reproducible investigation reports from stored
findings, observations, and evidence. Reports are deterministic given the same
stored data.

## 6. Running an investigation

1. Select a module (each launches independently).
2. The module runs read-only by default.
3. Inspect findings, observations, and evidence in the workbench.
4. If a module reports `PARTIAL`, review its `collection_gaps` to understand
   what could not be inspected and why.
5. Export or persist results as needed.

## 7. What is NOT in scope for the first release

- Automatic malware removal or destructive remediation.
- Centralized multi-tenant SOC, remote surveillance, or password recovery.
- Kernel-level drivers or memory acquisition.
