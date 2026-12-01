# Honeypot — realtime file-access decoy

A read-only, observation-only watcher for **one ordinary file or directory**.
When another process touches the decoy, the module identifies the process,
classifies the operation and immediately appends a JSON-lines alarm. It never
blocks, kills, quarantines or modifies anything, and never writes to the
watched path.

It is the only module that runs continuously; every other module takes a
bounded snapshot and exits.

## Invocation

```sh
sudo macfk run honeypot ~/Desktop/Lab01.md -w ~/Desktop/hp.log
```

- `macfk run` accepts an optional target argument, passed to the module as
  `options["target_path"]`.
- For `honeypot` only, `-w`/`--write` names the **alarm log**, not a
  `ModuleResult` JSON export. Other modules keep the raw-JSON `-w` behaviour.
- The alarm log is created (mode `0600`) if absent and appended to, never
  overwritten. Each alarm is one JSON object, flushed and `fsync`ed.
- The watch runs until Ctrl-C / SIGTERM, `watch.max_seconds` or
  `watch.max_events`. On stderr the CLI prints:

  ```
  watch: source=fs_usage alarms=0 events=0 stop=signal dedup=0 unparsed=0 log=…
  ```

  `stop=watcher_exited`, `stop=probe_failed` or any `gaps` entry means the
  watch was not healthy; `stop=signal` with `alarms=0` is a genuinely quiet
  watch. A quiet session is never proof the decoy was unwatched.

## Architecture

```
/usr/bin/fs_usage -w -F -f filesys
        │  stdout attached to a PTY (line-buffered)
        ▼
modules/honeypot/collector.py
   parse → string-only path match → noise filter → dedupe
        → AlarmWriter (0600, immediate fsync)
        → observations → findings → statistics
```

`fs_usage` fully buffers stdout when it is a pipe: short-lived `open`/`read`
lines from `cat` or `head` can sit in a 4 KiB buffer and be lost when the
child is killed on Ctrl-C. The collector gives the child a **pseudo-terminal**
as stdout so libc line-buffers each line, and drains the PTY once more after
stop before terminating the child.

The Python module preserves the `SecurityModule` / `ModuleResult` contract and
reuses the shared subprocess, observation and finding machinery.

## What is detected

| Operation | Alarm? |
|---|---|
| `open`, `openat`, `open_nocancel` | yes |
| `read`, `read_nocancel`, `readv`, `pread`, `pread_nocancel` | yes |
| `write`, `write_nocancel`, `writev`, `pwrite`, `pwrite_nocancel`, `sendfile`, `copyfile` | yes |
| `mmap` | yes |
| `unlink`, `rename`, `chmod`, `chown`, `symlink`, `mkdir`, `rmdir`, `execve` | yes |
| `close` and metadata-only lookups (`stat`, `access`, …) | no — noise, not an access decision |

**Important distinction:** an `open` is evidence that a process opened the
decoy. It is not a byte-level measurement of data consumed; `fs_usage` is a
sampling source and has no guaranteed delivery for short-lived reads.

## Detection behaviour

- **File mode:** exact path and its `/private` alias. **Directory mode:** the
  directory itself and every descendant.
- **Path matching is string-only.** Aliases and symlink targets are resolved
  once at startup. No `stat`, `lstat` or `resolve()` is called per event — that
  invariant prevents the self-feeding alarm loop seen in the old collector.
  Clipped paths are matched only when the fragment is unambiguous; a clean
  parent directory or a bare filename is never treated as a clipped path.
- **Process attribution:** fs_usage prints `process.N` where `N` is a **thread
  ID**. It is stored in `thread_id`, never labelled `pid`. The real `pid` stays
  `null` because the source cannot provide one.
- **Noise:** only background Desktop services (Finder, Spotlight, QuickLook,
  filecoordinationd, …), `fs_usage` and `macfk` are excluded by default.
  `cat`, `head`, `tail`, `grep` and `python` are **not** excluded — reading the
  decoy with them is exactly what should alarm.
- **Deduplication:** `watch.dedupe_seconds` defaults to `0`, so repeated
  accesses remain observable. When enabled, dedupe ignores thread IDs, so two
  processes are never collapsed into one. Suppressed counts are reported.
- **Probe:** at startup the module reads the decoy with `/bin/cat` and requires
  the watcher to see it. The probe is tagged and never becomes an alarm or a
  finding. A failed probe is a collection gap.
- **Honesty:** an early watcher exit, a PTY failure, an unwritable alarm log or
  a failed probe becomes an error and a collection gap — never a silent
  `SUCCESS`.

## Alarm format

```json
{"alarm":"honeypot_file_access","module":"honeypot",
 "timestamp":"2026-12-01T12:00:00+00:00","native_timestamp":"12:00:00.123456",
 "target":"/Users/me/Desktop/Lab01.md","operation":"open",
 "process":"cat","thread_id":4242,"fd":"9",
 "detail":"open F=9 /Users/me/Desktop/Lab01.md cat.4242"}
```

`thread_id` is a thread ID, not a PID; there is no `pid` field because
`fs_usage` cannot supply one. Unavailable fields are omitted or `null`, never
invented.

## Configuration

| Key | Default | Meaning |
|---|---|---|
| `watch.alarm_log` | `/var/log/hp-macfk.log` | JSONL alarm path (0600) |
| `watch.max_seconds` / `max_events` | `0` / `0` | session bounds; `0` = until stopped |
| `watch.operations` | see `config.yaml` | alarm-worthy fs_usage syscalls |
| `watch.dedupe_seconds` | `0` | `0` = keep every distinct access |
| `watch.exclude_processes` | background services | `cat`/`head`/`python` are never in this list |
| `watch.verify_watcher` | `true` | live `/bin/cat` probe; tagged, never alarmed |
| `watch.handle_signals` | `true` | graceful Ctrl-C / SIGTERM |
| `watch.require_root` | `true` | needed for fs_usage and the default root-owned log |
| `detection.enabled` / `confidence` | `true` / `high` | findings from access observations |

Runtime options shallow-merge into `watch` and `detection`.

## Manual verification (requires root)

```sh
printf 'honeypot test\nsecond line\n' > ~/Desktop/honeypot-test.txt
: > ~/Desktop/honeypot-test.log
sudo macfk run honeypot ~/Desktop/honeypot-test.txt -w ~/Desktop/honeypot-test.log
```

In a second terminal, with the watcher running:

```sh
cat ~/Desktop/honeypot-test.txt
head -n 1 ~/Desktop/honeypot-test.txt
tail -n 1 ~/Desktop/honeypot-test.txt
grep test ~/Desktop/honeypot-test.txt
python3 -c 'from pathlib import Path; print(Path.home().joinpath("Desktop/honeypot-test.txt").read_text())'
ls ~/Desktop              # directory mode only
```

Expected: one or more JSONL alarms per operation, with `process` `cat`, `head`,
`tail`, `grep`, `python3` etc. and a `thread_id` (never a fabricated PID).
Repeat an operation after a second — with `dedupe_seconds: 0` it must appear
again. Stop with Ctrl-C and check the `watch:` line on stderr.

Negative checks: reading an unrelated file must not alarm; the watcher's own
log writes must not alarm; a quiet healthy session must report
`stop=signal alarms=0`.

## Limitations

- **Root is required** for `fs_usage`; without it the module fails with an
  explicit `sudo` diagnostic instead of pretending the decoy is unwatched.
- `fs_usage` is a **sampling** source: paths are clipped to 28 bytes and
  short-lived reads can be missed. A quiet session is not proof of no access.
- It reports **thread IDs**, not PIDs. Attribution to a PID requires external
  correlation.
- Only `/private` path aliasing is handled; other symlinks are matched by path
  string, not by inode identity.
- No background daemon, web server, database or persistence is introduced.
