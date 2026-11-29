# MacSOC CLI Redesign — Specification

**Source of truth:** `docs/ux-redesign-plan.md` (objectives, constraints,
acceptance criteria). This document specifies the CLI command hierarchy,
argument naming, output formats, and error contract in detail.

**Implementation target:** `macfk/cli.py` (Typer-based), restoring the deleted
`macfk/` package.

---

## 1. Command hierarchy

```
macfk [GLOBAL FLAGS] <command> [ARGS] [COMMAND FLAGS]

Global flags (work before OR after the subcommand):
  --json      JSON output on stdout
  --jsonl     JSONL output on stdout (streams)
  --format F  csv | plain | markdown | html
  --output F  write result to file instead of stdout
  --no-color  suppress ANSI
  --quiet     suppress headers/summaries on stderr
  --verbose   full detail columns
  --version   print version and exit
  --help      show help

Commands:

  scan          Host security assessment
    host        General host security assessment
    processes   Process inventory & anomalies
    network     Network connections & listeners
    persistence Persistence mechanisms
    security    System security posture (hardening, extensions)

  hunt          Targeted threat hunting
    malware     Malware indicators & suspicious binaries
    persistence Persistence across all users (--all-users)
    network     Network connections over a time window (--since, --until)
    processes   Suspicious process behavior
    suspicious-files Unsigned / unusual files

  inspect       Deep-dive on a single entity
    process <pid|name>        Process investigation
    file <path>               File / executable investigation
    connection <addr:port>    Network connection investigation
    application <name>        Application investigation
    extension <id>            Extension investigation
    user <name>               User account investigation

  monitor       Live monitoring (read-only)
    processes   Process creation/termination
    network     New connections & listeners
    filesystem  File system changes

  collect       Incident-response artifact collection
    triage      Quick triage bundle (--case)
    logs        Log collection
    forensic    Full forensic collection (--case)

  findings      Analyst alert queue
    list        List findings (--severity, --status, --module, --source,
                --search, --limit)
    show <id>   Full finding detail with evidence
    search      Free-text search across findings

  cases         Investigation cases
    create      Create a new case
    list        List cases
    open <id>   Open a case for investigation
    export <id> Export case artifacts

  report        Investigation reports
    host        Host posture report
    security    Security assessment report
    incident <case-id>   Incident report (--format)
    forensic <case-id>   Forensic collection report (--format)

  tools         Tool catalog (module capabilities)
    list        List all tools grouped by category
    info <id>   Tool detail (permissions, description, outputs)
    doctor      Health check: modules, DB, permissions

  config        Effective paths & palette (no secrets)
```

### Backwards-compat aliases (deprecated, emit hint)

| Old command | New command | Hint |
|-------------|-------------|------|
| `macfk modules` | `macfk tools list` | "Use `macfk tools list` instead." |
| `macfk list` | `macfk tools list` | same |
| `macfk run <id>` | `macfk inspect process <id>` (or hunt) | "Use `macfk hunt processes` / `macfk inspect process` instead." |
| `macfk findings` | `macfk findings list` | "Use `macfk findings list` instead." |
| `macfk evidence` | (unchanged) | none |
| `macfk reports` | `macfk report` | "Use `macfk report` instead." |
| `macfk doctor` | `macfk tools doctor` | "Use `macfk tools doctor` instead." |
| `macfk tui` | (unchanged) | none |
| `macfk config` | (unchanged) | none |
| `macfk validate` | `macfk tools doctor` (subset) | "Use `macfk tools doctor` instead." |

---

## 2. Consistent argument naming

Use these exact names everywhere they apply:

| Argument | Meaning | Example values |
|----------|---------|----------------|
| `--severity` | Finding severity filter | INFO, LOW, MEDIUM, HIGH, CRITICAL |
| `--status` | Investigation status | new, triaged, suppressed, resolved, false_positive |
| `--module` | Module / tool ID | proc_hunter, net_hunter, ... |
| `--source` | Evidence / event source | proc_hunter, net_hunter, log_hunter, ... |
| `--search` | Free-text search | any string |
| `--since` | Start of time window | 24h, 7d, ISO timestamp |
| `--until` | End of time window | ISO timestamp |
| `--limit` | Max rows | integer, 0 = all |
| `--format` | Output format | json, jsonl, csv, plain, markdown, html |
| `--output` | Output file path | /path/to/file |
| `--case` | Case identifier | CASE-001 |
| `--all-users` | Include all users | boolean flag |
| `--path` | Filesystem path | /Users/... |
| `--pid` | Process ID | 1234 |

---

## 3. Output contract

### 3.1 Default (human) mode
- Stdout: human-readable table (Rich).
- Stderr: headers (`▸ Title`), summaries (`  text`), progress (`  … text`),
  errors (`✗ text`), warnings (`~ text`), successes (`✓ text`).
- Quiet mode (`--quiet` / `-q`): suppresses headers/summaries on stderr.

### 3.2 JSON mode (`--json`)
- Stdout: pure JSON (array of objects, or single object for `show` commands).
- Stderr: nothing (empty).
- Parseable by `jq`.

### 3.3 JSONL mode (`--jsonl`)
- Stdout: one JSON object per line.
- For list/search commands that return multiple rows.

### 3.4 CSV / Plain
- `--format csv`: CSV with header row on stdout.
- `--format plain`: tab-separated on stdout.

### 3.5 `--output <file>`
- Write result to file instead of stdout. Stdout stays empty; a confirmation
  goes to stderr.

---

## 4. Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | General error |
| 2 | Invalid usage / bad arguments |
| 3 | Command or module run failed |
| 4 | Resource not found (unknown module, finding, case, etc.) |

---

## 5. Command specs (representative subset)

### `macfk scan host`
**Purpose:** General host security assessment.
**Args:** none required.
**Flags:** `--severity`, `--limit`, `--format`, `--output`.
**Output:** Table of posture checks + high-priority findings.
**Exit:** 0 on success.

### `macfk hunt persistence --all-users`
**Purpose:** Investigate persistence mechanisms across all users.
**Args:** none.
**Flags:** `--all-users`, `--severity`, `--limit`, `--format`, `--output`.
**Output:** Table of persistence items (launch agents, login items, etc.).
**Exit:** 0 on success.

### `macfk inspect process 1234`
**Purpose:** Deep-dive on a process.
**Args:** `<pid\|name>` (required).
**Flags:** `--format`, `--output`.
**Output:** Process detail: PID, user, path, signature, parent, children,
open files, network connections, related findings.
**Exit:** 0 on success, 4 if process not found.

### `macfk findings list --severity high`
**Purpose:** List findings in the alert queue.
**Args:** none.
**Flags:** `--severity`, `--status`, `--module`, `--source`, `--search`,
`--limit`, `--format`, `--output`.
**Output:** Table: severity, confidence, status, module, rule, title, first
seen.
**Exit:** 0 on success.

### `macfk findings show <id>`
**Purpose:** Full finding detail with evidence.
**Args:** `<id>` (required).
**Flags:** `--format`, `--output`.
**Output:** Finding fields + evidence references + related entities +
recommended actions.
**Exit:** 0 on success, 4 if not found.

### `macfk collect triage --case CASE-001`
**Purpose:** Quick triage bundle for incident response.
**Args:** none.
**Flags:** `--case` (required), `--format`, `--output`.
**Output:** Summary of collected artifacts.
**Exit:** 0 on success.

### `macfk report incident CASE-001 --format html`
**Purpose:** Generate an investigation report.
**Args:** `<case-id>` (required).
**Flags:** `--format` (html, json, jsonl, markdown, csv), `--output`.
**Output:** Report bytes written to `--output` or stdout.
**Exit:** 0 on success.

### `macfk tools list`
**Purpose:** List all tools grouped by category (no internal module IDs
exposed as primary UI).
**Args:** none.
**Flags:** `--category`, `--format`, `--output`.
**Output:** Table grouped by: Processes, Network, Malware, Persistence,
Privacy, Forensics, System Security.
**Exit:** 0 on success.

### `macfk tools info <id>`
**Purpose:** Tool detail.
**Args:** `<id>` (required).
**Flags:** `--format`, `--output`.
**Output:** Description, permissions required, outputs, last execution,
collection gaps.
**Exit:** 0 on success, 4 if not found.

### `macfk tools doctor`
**Purpose:** Health check.
**Args:** none.
**Flags:** `--format`, `--output`.
**Output:** Module health, DB integrity, permission snapshot.
**Exit:** 0 on success, 1 if unhealthy.

### `macfk config`
**Purpose:** Effective paths and palette (no secrets).
**Args:** none.
**Flags:** `--format`, `--output`.
**Output:** version, modules_dir, default_db, palette colors.
**Exit:** 0 on success.

---

## 6. Help output

Every command's `--help` includes:
- One-line purpose.
- Argument descriptions.
- Flag descriptions with default values.
- `## Examples` section with 2–4 concrete invocations.
- `## Output` section describing stdout/stderr contract.
- `## Exit codes` for non-zero outcomes.

Example (`macfk hunt persistence --help`):

```
hunt persistence — Investigate persistence mechanisms across all users.

Usage: macfk hunt persistence [OPTIONS]

Arguments:
  (none)

Options:
  --all-users       Include persistence items for all user accounts.
  --severity TEXT   Filter by severity (INFO, LOW, MEDIUM, HIGH, CRITICAL).
  --limit INTEGER   Max rows; 0 = all.  [default: 50]
  --format TEXT     Output format: json, jsonl, csv, plain, markdown, html.
  --output PATH     Write result to file instead of stdout.
  --no-color        Suppress ANSI styling.
  --quiet           Suppress headers and summaries on stderr.
  --help            Show this message and exit.

## Examples

  # Hunt persistence for the current user
  macfk hunt persistence

  # Hunt persistence across all users (may require Full Disk Access)
  macfk hunt persistence --all-users

  # Only high-confidence results as JSON
  macfk hunt persistence --severity HIGH --json

## Output

  Data (table of persistence items) goes to stdout. Progress and summaries
  go to stderr. Use --json for machine-readable output.
```

---

## 7. Shell completion

Register Typer completion for bash, zsh, and fish:
```
macfk --install-completion
macfk show-completion
```

Completion covers: commands, subcommands, flags, flag values (severity,
status, format), and module/tool IDs.

---

## 8. Privilege & safety contract

- **No unexpected privilege elevation:** No command silently elevates to root.
  If a module requires a permission that isn't granted, the command reports
  it as an explicit scope limitation (collection gap) and continues with what
  it can access, or exits with a clear message.
- **No destructive commands:** No kill, delete, quarantine, remediation, or
  blocking commands exist. All commands are read-only or collection-only.
- **Explicit collection scope:** Every scan/hunt/collect command documents
  what it collects and what it cannot collect due to missing permissions.

---

## 9. Mapping to internal modules (not exposed as primary UI)

The CLI translates analyst commands to internal module IDs internally:

| Analyst command | Internal module(s) |
|-----------------|--------------------|
| `scan host` | system_profiler + hardening_audit |
| `hunt processes` | proc_hunter |
| `hunt persistence` | persistence_hunter |
| `hunt network` | net_hunter |
| `hunt malware` | malware_hunter |
| `hunt suspicious-files` | file_hunter + malware_hunter |
| `inspect process` | proc_hunter |
| `inspect file` | file_hunter |
| `inspect connection` | net_hunter |
| `collect triage` | forensic_kit (subset) |
| `collect forensic` | forensic_kit |
| `tools list` | all 16 modules, grouped by category |

This mapping lives in `macfk/cli.py` (or a `macfk/commands.py` module). The
internal module IDs remain available for backwards-compat aliases but are not
the primary user interface.

---

## 10. Files

- `macfk/__init__.py` — package init + `__version__`.
- `macfk/__main__.py` — `python -m macfk` entry → `main()`.
- `macfk/design.py` — palette constants (shared with TUI).
- `macfk/output.py` — `Renderer`, `OutputConfig`, `OutputFormat`, `Column`.
- `macfk/cli.py` — Typer app with the full command hierarchy.
- `tests/unit/test_cli_redesign.py` — CLI command tests.
- `tests/unit/test_cli_output.py` — output format tests.
- `tests/unit/test_cli_backwards_compat.py` — alias + deprecation tests.
