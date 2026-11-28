# AccountHunter

Local identity and authentication investigation (First.md Module 10).

## What it collects

- Local accounts from OpenDirectory (`/var/db/dslocal/nodes/Default/users`):
  name, UID, GID, shell, home, realname, account type (local vs service)
- Admin group membership (`.../groups/admin.plist`)
- SSH authorized keys per user (`~/.ssh/authorized_keys`)
- Remote Login state (`systemsetup -getremotelogin`)
- Login history (`/usr/bin/last`), active sessions (`/usr/bin/who`)
- Sudo log entries (`/var/log/sudo.log`)
- Failed-login count from the system auth log

## Permissions

- Root: **optional**. Other users' account plists and protected logs need it.
- Full Disk Access: **optional**.
- Missing access → `PARTIAL` status with an explicit `collection_gap`, never
  silent success.
- Read-only: no accounts or permissions are modified.

## Detection rules (`rules/accounts/`)

| Rule | Meaning |
|------|---------|
| MAC-ACCT-001 | Administrator account not on the expected list |
| MAC-ACCT-002 | SSH authorized key not on the expected fingerprint list |
| MAC-ACCT-003 | Remote Login enabled but not expected |
| MAC-ACCT-004 | New non-service account |
| MAC-ACCT-005 | Failed-login count above threshold |

Expected administrators, expected SSH key fingerprints, expected Remote Login
state, the recent-account window, and the failed-login threshold are
configurable in `config.yaml`.

## Sample output

See `sample_output.json` for a representative (truncated) `ModuleResult`.
Observation types: `account`, `ssh_authorized_key`, `remote_login`,
`login_history`, `sudo_entry`, `active_session`, `authentication`.

## Tests

`python -m pytest modules/account_hunter/tests -q` — 45 tests, synthetic
fixtures only (dslocal-style plists, authorized keys, last/who/sudo/auth log
output). Nothing depends on the developer's live Mac.

## Limitations

- Account creation time is not authoritative in OpenDirectory; the collector
  uses the `created` field when present.
- Remote Login is read via `systemsetup`; sshd granular configuration
  (`/etc/ssh/sshd_config`) is not parsed.
- Failed-login counting depends on `/var/log/auth.log`; when unavailable the
  source is reported as a gap rather than assumed clean.
