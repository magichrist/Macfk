<center>

# ✦ MacSOC ✦

*Local-first, read-only macOS security investigation — cozy terminal, serious forensics.*

</center>

MacSOC is a modular blue-team and DFIR workbench for macOS. Python orchestrates
collection, normalization, detection, storage and reporting; an optional Swift
track covers native macOS APIs. It runs on Apple Silicon and Intel, and it never
blocks a process, deletes a file, changes a permission, or remediates anything.
Every module is a read-only snapshot. When evidence cannot be read, the result
says so instead of pretending the host is clean.

## ✧ At a glance

| | |
|---|---|
| **Modules** | 16, each with a manifest, config and declarative rules where relevant |
| **Interface** | one `macfk` CLI — tables for humans, raw JSON for machines |
| **Outputs** | findings, evidence references, observations, collection gaps |
| **Workflows** | run → export → analyse → diff |
| **Posture** | read-only, failure-isolated, evidence-backed |

```sh
macfk tools list                       # one table: all 16 modules + health
macfk run proc_hunter                  # human summary on stdout, progress on stderr
macfk run net_hunter -w /tmp/net.json  # whole ModuleResult as raw JSON
macfk analyse /tmp/net.json            # fact-only forensic report, no live collection
```

## ♡ Get started

Requires Python 3.12+ on macOS. The pinned `.venv` is authoritative — use
`.venv/bin/macfk` or `.venv/bin/python -m macfk` for every command below.

```sh
scripts/dev_setup.sh          # creates .venv, installs the package + `macfk`
.venv/bin/macfk --version     # macfk 0.1.0
```

A first investigation in three steps:

```sh
macfk run persistence_hunter -w /tmp/persist-01.json
macfk analyse /tmp/persist-01.json
macfk config                  # effective paths, database and palette
```

## ✦ Features

**Snapshot modules, not guesses.** Each module owns one slice of the host and
returns the same contract: observations, findings, read-only evidence references,
warnings, errors and collection gaps.

| Category | Modules |
|---|---|
| Processes | `proc_hunter` |
| Network | `net_hunter` |
| Malware | `malware_hunter` |
| Persistence | `persistence_hunter` |
| Privacy | `account_hunter`, `browser_hunter`, `extension_hunter`, `privacy_hunter` |
| Forensics | `log_hunter`, `forensic_kit`, `data_guard`, `honeypot` |
| System Security | `system_profiler`, `hardening_audit`, `device_hunter`, `vuln_hunter` |

**Rules decide what gets exported.** `log_hunter` reads hundreds of thousands
of log lines but exports only records that fired a suspicion rule in
`rules/logs/` — auth failures, suspicious commands, TCC changes, off-hours
privilege use, burst and sequence patterns. A quiet host produces a tiny
export, not a 650 MB dump. Rules are declarative YAML: event matches,
threshold bursts and ordered sequences with configurable time windows. The
raw line count, discarded noise, export mode, matched rule ids and any export
cap are all recorded in `statistics`.

**Live file honeypot.** `honeypot` is the one realtime module: it watches a
file or directory until Ctrl-C and appends every detected access to
`/var/log/hp-macfk.log`:

```sh
sudo macfk run honeypot /path/to/honeyfile                    # watch until Ctrl-C
sudo macfk run honeypot /path/to/directory -w /tmp/hp.jsonl   # -w = the alarm log
```

Its only source is macOS **`fs_usage`** (`-w -F -f filesys`), which needs root.
It observes opens, reads, writes, memory maps, renames, deletes and permission
changes on ordinary files, including accesses by `cat`, `head`, editors and
scripts. `fs_usage` is a sampling source: paths are clipped, thread IDs are
reported instead of PIDs, and short-lived reads can be missed — a quiet
session is never proof the decoy was unwatched. See
`modules/honeypot/README.md` for the PTY streaming design, configuration and
manual verification.

For `honeypot` only, `-w`/`--write` names the **alarm log**, not a ModuleResult
JSON export — the module's durable output is the realtime log. The default
`/var/log/hp-macfk.log` is not used when `-w` is given. Each access becomes an
observation and a finding; the log is one JSON object per line, mode `0600`.
On stderr the module prints a
`watch: source=fs_usage alarms=… events=… stop=… dedup=… unparsed=… log=…`
summary, and any early watcher exit or failed probe becomes an error and a
collection gap rather than a silent `SUCCESS`. `watch.max_seconds` and
`watch.max_events` in `modules/honeypot/config.yaml` can bound a session.
Everything else remains a read-only snapshot.

**Command families** (the old `modules`, `list`, `reports`, `doctor` and `validate`
aliases still work, but print a deprecation note):

```sh
macfk scan host               # host security assessment
macfk hunt malware            # targeted threat hunting
macfk inspect process 4242    # deep-dive on one entity
macfk monitor processes       # read-only snapshot, not continuous telemetry
macfk collect logs            # artifact collection
macfk findings list --severity HIGH
macfk cases list
macfk report host
```

**Export, analyse, compare.** `-w`/`--write` writes the complete raw
`ModuleResult` — findings, evidence, observations, gaps, warnings, errors and
statistics — as deterministic, diff-friendly JSON. `analyse` reads that file
offline and renders findings, supporting evidence, pivot entities, a timeline,
collection statistics and collection gaps. It never recommends actions or
invents investigation steps. `diff` compares two snapshots by asset identity or
content fingerprint, so random UUID churn is never reported as a change.

```sh
macfk run net_hunter -w /tmp/net-001.json
# ... system changes ...
macfk run net_hunter -w /tmp/net-002.json
macfk diff /tmp/net-001.json /tmp/net-002.json
macfk diff /tmp/net-001.json /tmp/net-002.json --json
```

**Machine formats.** `--json`, `--jsonl`, `--csv`, `--plain`, `--markdown` and
`--html` can be placed before or after the subcommand. `-f/--format` is the
explicit form. Interactive progress goes to stderr and is disabled for machine
formats and `--quiet`, so piped output stays clean.

## ⟡ How it works

Every module follows the same path:

```text
manifest + config.yaml
        ↓
collector ── read-only OS queries, argument arrays, timeouts
        ↓
normalizer ── shared Observation shape
        ↓
detection engine ── declarative YAML rules
        ↓
ModuleResult ── findings + evidence + gaps + statistics
        ↓
run (stdout) / -w (raw JSON) / analyse (offline report) / diff (delta)
```

A few boundaries worth remembering:

- **A partial result says it is partial.** Unreadable paths, permission limits,
  timeouts and capped captures become `collection_gaps` and `PARTIAL`, never a
  silent `SUCCESS`.
- **Unknown is not zero.** Missing evidence is reported as missing; it is not
  converted into an empty finding set.
- **Evidence is a reference, not a copy.** Modules hash and describe files in
  place; they never copy collected artifacts into the report.
- **Rules are data.** Detection rules are YAML validated against a frozen
  schema. No executable code is loaded from rule files.
- **Snapshots are not streams.** `monitor` and `data_guard` take bounded
  snapshots or analyse supplied events; neither claims continuous telemetry.

## ☾ Configuration

Per-module defaults live in `modules/<name>/config.yaml`; runtime options
override them. A few settings that change real behavior:

| Setting | Default | Effect |
|---|---|---|
| `log_hunter.collection.last` | `5m` | Debug-inclusive lookback window |
| `log_hunter.collection.debug` | `true` | include Debug-level messages |
| `log_hunter.collection.timeout` | `240` | seconds allowed for the capture |
| `log_hunter.export.mode` | `rule_matches` | `rule_matches`, `security_events` or `all` (verbose) |
| `log_hunter.export.max_records` | `5000` | safety cap on exported observations; reaching it is a warning |
| `log_hunter.detection.auth_failure_threshold` / `..._window_minutes` | `5` / `60` | sliding-window brute-force rule |
| `log_hunter.detection.off_hours_start` / `..._end` | `22:00` / `06:00` | UTC window for the off-hours privilege rule |
| `honeypot.watch.alarm_log` | `/var/log/hp-macfk.log` | where realtime access alarms are appended (mode `0600`) |
| `honeypot.watch.dedupe_seconds` | `0` | `0` keeps every distinct access observable |
| `honeypot.watch.verify_watcher` | `true` | live `/bin/cat` probe; tagged, never alarmed |
| `honeypot.watch.max_seconds` / `max_events` | `0` / `0` | bounds for a watch session (`0` = until Ctrl-C) |
| `malware_hunter.scan.paths` | `/tmp`, LaunchAgents/LaunchDaemons, `/usr/local/bin` | executable scan roots |
| `malware_hunter.scanners.enable_yara` / `enable_clamav` | `true` | optional scanners; absence becomes one warning, not a crash |

`macfk config` shows the effective version, module directory, database path and
palette without printing secrets.

## ◈ Architecture

```text
macfk/              unified CLI, table renderer, stderr progress, terminal palette
core/               module manager, execution, detection, storage, findings,
                    contracts, normalization, core/api (shared CoreAPI),
                    and core/diff (offline comparison)
schemas/            frozen JSON schemas for contracts and detection rules
modules/            16 investigation modules (collector/normalizer/detections/module)
rules/              declarative YAML rules, grouped by domain
apps/launcher/      legacy module runner
integrations/       optional YARA and ClamAV adapters
native/             optional Swift components (OSLog bridge); see native/oslog_bridge/
```

`core/contracts` defines the shared `ModuleResult`, `Observation`, `Finding` and
`Evidence` shapes. The manager validates every manifest and result against the
schemas, and isolates failures so one broken module cannot take down a run.
`core/api` is the single adapter the CLI uses to reach modules, findings,
evidence and storage. Honeypot's realtime watch uses `fs_usage` directly.

Output is either an analyst table or machine JSON — there is no separate
interactive application to learn. Tables carry icon *and* label for severity, so
colour is never the only signal.

## 🧪 Tests & checks

```sh
scripts/test.sh core/contracts/        # scoped tests; an explicit path is required
ruff check .                           # lint
ruff format .                          # formatting
.venv/bin/python -m pytest -q          # full suite (release validation only)
```

Write synthetic fixtures only — the developer's Mac is never the test dataset.
See `CONTRIBUTING.md` for ownership and test conventions.

Honest note: at the time of writing, `python -m pytest tests core modules -q`
reports **986 passed** and **6 failures** in
`core/contracts/tests/test_documentation.py`. Those failures are missing-file
errors for `docs/ARCHITECTURE.md`, ADRs and architecture notes that are not
present in this checkout — they do not indicate a failing module.

## ⚠ Known limitations

- Collection is a snapshot for 15 modules. `honeypot` is the exception: it is
  a realtime, read-only filesystem watch that runs until stopped, and it needs
  root for `fs_usage` and `/var/log`. It observes access — it does not block
  or modify the process that touches the decoy.
- Protected areas (TCC databases, `/var/db/lockdown`, some log and preference
  stores) require Full Disk Access; without it they appear as gaps, not as
  clean results.
- Optional scanners are optional. YARA and ClamAV are detected at runtime; if
  absent, the module records one warning and still reports other evidence.
- A Debug-inclusive `log_hunter` window is large to *read*: the default 5
  minutes can exceed 300k lines. Collection is still bounded and the 1M-line
  runaway guard reports a `PARTIAL` gap when hit. The *export* is not that
  large — only rule-matched records are written, and `export.max_records`
  caps them. An empty evidence set means no rule matched in the window; the
  raw and discarded counts say so.
- `data_guard` only analyses file events supplied to it; a plain run has no
  events to judge and says so.
- Unsigned, temporary or unusual files are leads, not verdicts. Findings are
  facts with confidence levels, not proof of compromise.

## ♡ Troubleshooting

| Symptom | Cause | Next step |
|---|---|---|
| `run` reports `PARTIAL` with collection gaps | protected or missing source | read the gap's `required_permission`; grant Full Disk Access or narrow the path |
| `analyse` exits 2 | input is not a module-result export | run `macfk run <id> -w file.json` first |
| `log_hunter` says "record cap" | window too wide for the guard | lower `collection.last` or disable `collection.debug` |
| `log_hunter` export is empty | no rule matched in that window, or detection disabled | widen `collection.last`, check `rules/logs/`, or set `export.mode: security_events` |
| `log_hunter` says "export cap reached" | more relevant records than `export.max_records` | raise the cap, narrow the window, or disable a noisy rule |
| No findings, but many observations | rules matched no suspicious fact | check `macfk tools info <id>` and the module's `rules/` directory |
| Table looks plain or wide | `--no-color`, narrow terminal, or machine format | drop `--no-color`; widen the terminal; use the default human table |
| `honeypot` fails with "needs root" | `fs_usage` needs root, and the default `/var/log` alarm log is root-owned | run `sudo macfk run honeypot <path> -w <writable-log>` |
| `-w` produced no JSON for `honeypot` | expected: `-w` is the alarm log for this module | open the path passed to `-w`; other modules still export JSON |
| `honeypot` reports no access | either the decoy was untouched or the watcher died early | read the `watch:` line and `statistics.watch_stop_reason`: `stop=watcher_exited` / `probe_failed` means no reliable watch; `stop=signal` with `alarms=0` is a quiet watch |
| `honeypot` misses a long path | `fs_usage` clips pathnames to 28 bytes | handled via `-F` and string-only clipped-path matching; keep the watched path short if in doubt |
| `honeypot` fills the log without user activity | Finder/Spotlight/QuickLook metadata checks are filtered; only open/read/write/unlink/rename and similar alarm by default | keep `watch.exclude_processes`, `watch.operations` and `watch.dedupe_seconds` at their defaults |
| `macfk` not found | package not installed in the active env | run `scripts/dev_setup.sh` and use `.venv/bin/macfk` |

## License

MIT — see `LICENSE` (Copyright 2026 MacSOC project).
