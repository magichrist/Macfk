# Honeypot — realtime file-access decoy

A read-only, realtime watch over one file or directory. When anything opens,
reads, writes, closes or changes metadata on the watched path, Honeypot
appends an alarm to `/var/log/hp-macfk.log` and reports the access as an
observation and a finding. It never blocks, kills, or modifies the process
that touched the decoy, and it never writes to the watched path.

## Usage

```sh
sudo macfk run honeypot /path/to/honeyfile
sudo macfk run honeypot /path/to/honeyfile -w /tmp/my-alarms.jsonl
sudo macfk run honeypot /path/to/directory
```

**`-w`/`--write` is special here.** Honeypot's durable output is the alarm
log, so `-w <path>` names that log instead of a ModuleResult JSON export. When
`-w` is given, `/var/log/hp-macfk.log` is not used at all. The chosen file is
created empty at startup and appended to for every access; the summary table
is still printed, but no JSON result file is written. All other modules keep
the normal `-w` = raw JSON export behavior.

The watch runs until **Ctrl-C** (or SIGTERM), after which a summary
`ModuleResult` is rendered. A missing path or missing root fails with an
explicit message instead of pretending the file is watched.

## How it works

```text
sudo macfk run honeypot <path>
        ↓
resolve target (symlinks, e.g. /etc → /private/etc)
        ↓
fs_usage -w -f filesys            (streamed, root only)
        ↓
parse syscall + fd + path + process.pid
        ↓
match target ──→ alarm JSONL in /var/log/hp-macfk.log (flushed immediately)
        ↓
observations + findings + session statistics
```

- **Path events** (`open`, `unlink`, `rename`, `stat`, …) are matched directly.
  `fs_usage` prints only 28 bytes of a pathname, so `-F` keeps the front of a
  clipped path and matching also accepts front- or tail-clipped fragments.
- **Descriptor events** (`read`, `write`, `close`, …) are correlated back to
  the path recorded at `open`, keyed by `(pid, fd)`.
- At startup the module reads the watched path with `/bin/cat` and waits
  briefly to confirm `fs_usage` can see it (`watch.verify_watcher`, on by
  default). The probe is never alarmed or reported as a finding; if it is not
  observed, the run is `PARTIAL` with a `watcher_probe` gap. This catches a
  watcher that is alive but blind.
- **Metadata noise is ignored by default.** `stat`/`getattrlist`/`access`
  and `close` are not alarm operations: Finder, Spotlight (`mds`,
  `mds_stores`, `mdworker_shared`), QuickLook and `filecoordinationd` issue
  them continuously on every Desktop file. Those processes are also excluded
  by name. Enable the metadata operations explicitly if an investigation
  needs them.
- If `fs_usage` exits on its own before you stop the watch, the run is
  `PARTIAL` with a collection gap — a dead watcher is never reported as a
  silent `SUCCESS`. The gap includes the tool's stderr and a direct check
  command.
- The module's own filesystem noise is excluded by process name with prefix
  matching (`python3` also excludes `python3.14`), and path matching uses
  strings only — no `stat`/`resolve()` per event, which would otherwise feed
  `fs_usage` and create a self-sustaining alarm flood.
- Repeated identical syscalls (many `read`s from one `cat`) are collapsed
  within `watch.dedupe_seconds`; the suppressed count is reported in
  `statistics.alarms_deduplicated`.
- Unparseable lines are counted, never fabricated into events.
- Self-generated noise (`fs_usage`, `macfk`, `python3`) is excluded by
  process name.

## Alarm log

One JSON object per line, appended and flushed for every access:

```json
{"alarm":"honeypot_file_access","module":"honeypot","timestamp":"2026-12-01T12:00:00+00:00","native_timestamp":"12:00:00.123456","target":"/private/etc/hosts","operation":"read","process":"cat","pid":4242,"fd":"9","detail":"read F=9"}
```

No process is stopped and no file is copied. If the alarm log cannot be
written, the watch reports a collection gap and `PARTIAL` rather than silently
dropping alarms.

## Configuration

`config.yaml` (overridable by module options):

| Setting | Default | Effect |
|---|---|---|
| `watch.alarm_log` | `/var/log/hp-macfk.log` | alarm destination (JSONL); overridden by CLI `-w` |
| `watch.max_seconds` | `0` | stop after N seconds; `0` = until interrupted |
| `watch.max_events` | `0` | stop after N accesses; `0` = no cap |
| `watch.operations` | open/read/write/close plus metadata ops | syscalls that alarm |
| `watch.exclude_processes` | `fs_usage`, `macfk`, python variants, Finder, Spotlight (`mds*`), QuickLook, `filecoordinationd`, `launchd`, kernel | prefix-aware background-noise filter |
| `watch.dedupe_seconds` | `1.0` | collapse identical alarms in this window (`0` = off) |
| `watch.verify_watcher` | `true` | probe the path at startup; fail `PARTIAL` if the watcher is blind |
| `watch.handle_signals` | `true` | turn Ctrl-C/SIGTERM into a graceful stop |
| `watch.require_root` | `true` | refuse to start without root |
| `watch.target` | `null` | optional default path when no CLI argument is given |
| `detection.enabled` / `confidence` | `true` / `high` | findings for observed accesses |

## Outputs

- **Observations**: `file_access`, with the original fs_usage timestamp,
  operation, path, process identity and FD.
- **Findings**: `MAC-HONEY-FILE-ACCESS` per access. Severity reflects the
  operation (`write`/`unlink`/`rename`/`chmod` are HIGH; open/read/exec are
  MEDIUM; others LOW). It is a fact, not a verdict about the process.
- **Statistics**: resolved target, file vs directory mode, duration, stop
  reason, alarms written, access count, unparsed-line count and alarm path.
- **Honest gaps**: a failed watcher or alarm writer becomes an error and a
  collection gap; a quiet session is `SUCCESS` with a warning.

## Permissions and limitations

- **Root is required.** `fs_usage` uses the kernel tracing facility. The
  default alarm log also lives in root-owned `/var/log`; with `-w <path>` you
  choose a different destination, but root is still needed for the watch
  itself. Without root, the module fails with sudo guidance that names the
  actual destination.
- Coverage follows `fs_usage`: very short-lived accesses and kernel-internal
  reads may not be visible. Descriptor correlation depends on seeing the
  matching `open` first.
- The watch is read-only. It cannot block, quarantine or terminate anything.
- The manifest timeout is 24 hours; normal use ends with Ctrl-C well before
  that. A background/detached daemon is deliberately out of scope.
- Synthetic fixtures only in tests; nothing depends on the developer's Mac.
