# SecureCode Gate — Admin Guide

For the people who run the portal: managing users and roles, changing the rule configuration,
reading the audit log, and responding to an incident. Owner: Rayan Ahmad Khan. Setting up and
starting the server is in the [setup guide](setup-guide.md).

Everything here was checked against a running server on 2026-11-27 (Windows 11, PowerShell 5.1,
Python 3.12).

Contents: [Roles](#1-roles) · [Users](#2-users) · [Rule configuration](#3-rule-configuration) ·
[Audit log](#4-audit-log) · [Incident response](#5-incident-response) ·
[Incident commands](#incident-commands)

## 1. Roles

Every request is checked on the server; hiding a button in the browser is only a convenience.

| What | Viewer | Analyst | Admin |
|---|:-:|:-:|:-:|
| Sign in, see scan history, findings and evidence | ✓ | ✓ | ✓ |
| Upload a project (scan) | | ✓ | ✓ |
| Suppress a finding, with a justification | | ✓ | ✓ |
| Export JSON / SARIF reports | | ✓ | ✓ |
| Un-suppress a finding | | | ✓ |
| Rule configuration, audit log, manage user accounts (**Admin** page) | | | ✓ |

All analysts and admins see all scans; there is no per-team separation. A request a role isn't
allowed to make gets a plain "You do not have permission" (403), and is recorded in the audit log
as `access.denied`.

Give each person the lowest role that is enough. Keep the number of admins small: an admin can
change what the scanner reports, for everyone.

## 2. Users

### Create a user

**Admin → Create user**: username, password (twice) and role, then **Create user**. A summary
asks you to confirm ("I understand…") before **Create account**: creating an account, an admin
especially, is a high-impact action.

- Username: 3–32 letters, digits, dots, dashes or underscores. Usernames are unique ignoring
  case, so `Maria` is refused when `maria` exists (no look-alike accounts).
- Password: at least 12 characters and at most 72 bytes. Give it to the person over a different
  channel than the username (for example, in person or by phone). People can't change their own
  password; an admin resets it for them (below).
- Each new account is audited as `user.create`, with the username and role (never the password).

The three starting accounts (`admin`, `analyst`, `viewer`) come from `python scripts/seed_users.py`
and the passwords in `.env` ([setup guide §5](setup-guide.md#5-create-the-first-users)). In a real
deployment, change those passwords after the first sign-in (**Reset password…** below, on your
own account too) and remove them from `.env`.

### Manage accounts

**Admin → Users** lists every account with its role and status: **active**, **locked** (too many
wrong passwords; it lifts by itself after 15 minutes) or **disabled** (by an admin). Each row has:

| Button | What it does | Takes effect |
|---|---|---|
| **Disable…** | The account can't sign in, and **every open session ends**. Use it for a suspected compromise, or when someone leaves | At once: their next click gets "sign in again" |
| **Enable…** | Lifts a disable, or a lockout from wrong passwords | At once |
| **Change role…** | Viewer, analyst or admin | Their next request, without signing them out |
| **Reset password…** | Sets a new password (same rules as a new account) and **ends every session**. A disabled account stays disabled | At once |

Every one of them shows what will happen and needs the confirmation box ticked, and each is recorded
in the audit log (`user.disable`, `user.enable`, `user.role_change`, `user.password_reset`) with who
did it and to which account; never the password.

Safety rules the server enforces:
- You can't disable your own account or change your own role (ask another admin). You *can* reset
  your own password; you are then signed out and sign in with the new one.
- The last enabled admin can't be disabled or demoted, so the portal always has an administrator.

### Automatic protections

- 5 wrong passwords lock an account for 15 minutes (`SCG_LOCKOUT_THRESHOLD`,
  `SCG_LOCKOUT_MINUTES`). While it is locked, the "locked" message is only shown to someone who
  types the correct password, so an attacker can't use it to confirm an account exists.
- Sign-in is limited to 5 tries per minute per IP address and username; uploads to 10 and report
  exports to 30 per minute per user. Hitting a limit returns 429 "Try again later" and is audited
  as `ratelimit.hit`.
- Sessions end after 30 minutes without activity and 8 hours at most.

## 3. Rule configuration

**Admin → Rule configuration** controls what new scans report:

- **Minimum confidence to report**: `Low` reports everything; `Medium` or `High` drops less
  certain findings from new scans.
- **Enabled**: turn a rule off entirely.
- **Severity**: override the rule's default severity (for example, `PY005` weak hashes from
  medium to low if your code base only uses MD5 for checksums).

To change it:

1. Change the settings. The page counts the unsaved changes; **Discard changes** undoes them.
2. Write a **change note** (3–500 characters): why you're changing it. It is stored with the
   version and in the audit log.
3. **Review and save…** lists every change. Tick "I understand that new scans will use the new
   version" and choose **Save new version**.

What happens:

- Every save creates a **new version**: 1, 2, 3, … Old versions are never edited.
- **Only new scans use it.** Each scan records the version it ran with
  (`rule_config_version`), so earlier results and reports stay exactly as they were. To see a
  project under the new rules, upload it again.
- The save is audited as `config.change`, with your note and the before/after of each setting.
- To undo a change, set the values back and save again with a note. That makes another new
  version; nothing is erased.

Invalid values are refused with a message saying what is allowed, for example
`rules.PY005.severity: must be one of critical, high, medium or low`.

If you script it with the API (`PUT /api/admin/rules`, see [contracts](contracts.md)), send the
**whole** configuration: a rule you leave out goes back to its default.

## 4. Audit log

**Admin → Audit log** shows every security-relevant event, newest first. Filter by
**Action**, **Actor** (username or user id), **Outcome** and how many to **Show** (25–200), then
**Apply filters**. **Load older events** pages further back, and **Show** in a row opens its details.

The log is **append-only**: the database itself refuses to change or delete an entry
(`audit log is append-only`), and no screen or API can. It never stores passwords, session tokens
or secrets.

| Action | Recorded when | Useful details |
|---|---|---|
| `login.success` / `login.failure` | someone signs in, or fails to | reason for a failure; whether it locked the account |
| `logout` | someone signs out | |
| `access.denied` | a request is refused: wrong role, or a missing/wrong CSRF token | method and path |
| `ratelimit.hit` | a sign-in, upload or export limit is reached | which limit |
| `scan.submit` / `scan.completed` | an upload arrives / a scan finishes | file name, size, SHA-256; finding count, rule version, duration |
| `scan.rejected` | an upload breaks a rule (too big, zip bomb, `../` paths, …) | the error code |
| `scan.failed` | a scan fails, or was interrupted by a server restart | the error code |
| `finding.suppress` / `finding.unsuppress` | a finding is suppressed or reopened | the reason, who suppressed it |
| `report.export` | someone downloads a JSON or SARIF report | format, how many findings left the server |
| `config.change` | a rule configuration version is saved | note, from/to version, every changed setting |
| `user.create` | an account is created (in the portal or by the seed script) | username, role |
| `user.disable` / `user.enable` | an admin disables or re-enables an account | username, role or previous status, how many sessions were ended |
| `user.role_change` | an admin changes someone's role | username, from, to |
| `user.password_reset` | an admin sets a new password | username, how many sessions were ended (never the password) |

Each entry also has the time (UTC), the actor and their role at the time, the target, the outcome
(`success`, `denied` or `error`) and the IP address. Events from the server itself, such as the
seed script or a restart, show the actor as **system**.

To keep a copy outside the portal (for example, attached to an incident report), see
[export the audit log](#export-the-audit-log).

## 5. Incident response

Keep it in this order: **contain, preserve, investigate, recover, record.**

### A user's account may be compromised

(Password shared or phished, unexpected activity, a lost laptop.)

1. **Contain.** **Admin → Users → Disable…** on that account. It also ends every open session,
   so whoever is using it is out at once.
2. **Preserve.** [Back up the database](#back-up-the-database) and
   [export the audit log](#export-the-audit-log) before changing anything else.
3. **Investigate** in the audit log with Actor = that username:
   - `login.success` / `login.failure`: when, and from which IP addresses;
   - `report.export`: which scans' reports left the server;
   - `finding.suppress`: findings they hid (these could hide real vulnerabilities);
   - `config.change`: if they were an admin, rules they changed;
   - `user.create`, `user.role_change`, `user.password_reset`: if they were an admin, accounts
     they created or changed.
4. **Recover.**
   - Reopen suspicious suppressions: on the scan's page, use un-suppress (admin only).
   - Set changed rules back on the Admin page, with a note pointing to the incident.
   - **Disable…** any accounts they created, and undo role changes they made.
   - **Reset password…**, then **Enable…**, and give the new password to the person over a separate
     channel. If the account shouldn't come back, leave it disabled.
5. **Record** what you found and what you did. Everything done in the portal is already in the
   audit log; note anything done outside it.

### Someone is guessing passwords

The audit log shows many `login.failure` events (filter Action = `login.failure`), often with
`ratelimit.hit`, usually from one IP address. The portal already slows this down: 5 tries per
minute, and a 15-minute lock after 5 wrong passwords. If it continues against one account,
**Disable…** it until it stops, and tell the person. Repeated attempts
from one address can be blocked in the machine's firewall.

### An unwanted rule change

Filter Action = `config.change`. Each entry shows who changed what, from which value to which, and
their note. Set the values back on the Admin page (a new version, with a note). Scans made in
between are labelled with the version they used; upload those projects again to get results under
the restored rules.

### A report was shared where it shouldn't be

Filter Action = `report.export` to see who downloaded which scan's report, when, and in which
format. Reports never contain the redacted secret values, but they show where the vulnerable code
is. If a report lists hardcoded secrets (`GEN001`), change those secrets in the real system: they
are exposed in the source code regardless of the report.

### An admin account is compromised

Do the steps for a compromised account. If it was the only other admin, first make a trusted user
an admin with **Change role…**, so the portal stays manageable after you disable it. Review every
`config.change` and `user.*` event it made. If the attacker has locked every other admin out, use
the [incident commands](#incident-commands) on the server.

### The server crashed

Start it again. Interrupted scans are marked failed and their uploaded code is deleted
automatically. See [setup guide §9](setup-guide.md#9-recovery-after-a-crash) for checking and
restoring the database.

## Incident commands

**Use the Admin page whenever you can**: it is audited. These commands are for when you can't, for
example when no admin can sign in, and for evidence: backing up the database and exporting the
audit log.

Run them in a terminal **on the server machine**, from the project root, with the virtual
environment active ([setup guide §3](setup-guide.md#3-create-the-virtual-environment)). Each line
works unchanged in PowerShell and in bash. Replace `maria` with the username. They use the default
database `data/securecode_gate.db`; if you changed `SCG_DB_PATH`, change the path in the command.

They work while the server is running, and take effect on the next request.
**The account commands are not recorded in the audit log**: write down what you did, when and why.

### Back up the database

```powershell
python -c "import sqlite3; s=sqlite3.connect('data/securecode_gate.db'); d=sqlite3.connect('data/incident-backup.db'); s.backup(d); d.close(); print('backup written')"
```

### Export the audit log

Writes every event to `data/audit-export.json`:
```powershell
python -c "import sqlite3,json; c=sqlite3.connect('data/securecode_gate.db'); c.row_factory=sqlite3.Row; rows=[dict(r) for r in c.execute('SELECT * FROM audit_events ORDER BY id')]; open('data/audit-export.json','w',encoding='utf-8').write(json.dumps(rows, indent=1)); print(len(rows), 'events written')"
```

### List users

```powershell
python -c "import sqlite3; c=sqlite3.connect('data/securecode_gate.db'); [print(*r, sep=' | ') for r in c.execute('SELECT username, role, failed_logins, locked_until, created_at FROM users ORDER BY created_at')]"
```

### Lock an account and sign it out

The account stays locked until you unlock it. A sign-in attempt then gets "account locked"
(or "invalid username or password" with a wrong password):
```powershell
python -c "import sqlite3,sys; c=sqlite3.connect('data/securecode_gate.db'); u=sys.argv[1]; n=c.execute('UPDATE users SET locked_until=? WHERE username=?', ('9999-12-31T00:00:00Z', u)).rowcount; s=c.execute('DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE username=?)', (u,)).rowcount; c.commit(); print(f'{u}: locked={n}, sessions ended={s}')" maria
```
`locked=0` means no user has that name.

### Unlock an account

Also clears the wrong-password counter:
```powershell
python -c "import sqlite3,sys; c=sqlite3.connect('data/securecode_gate.db'); n=c.execute('UPDATE users SET locked_until=NULL, failed_logins=0 WHERE username=?', (sys.argv[1],)).rowcount; c.commit(); print('unlocked', n)" maria
```

### Reset a password

Asks for the new password without showing it, applies the same rules as account creation, unlocks
the account and ends its sessions (the old password and open sessions stop working at once):
```powershell
python -c "import sqlite3,sys,getpass; from backend.app.auth.passwords import check_password_policy, hash_password; u=sys.argv[1]; p=getpass.getpass('New password for '+u+': '); check_password_policy(p); c=sqlite3.connect('data/securecode_gate.db'); n=c.execute('UPDATE users SET password_hash=?, failed_logins=0, locked_until=NULL WHERE username=?', (hash_password(p), u)).rowcount; s=c.execute('DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE username=?)', (u,)).rowcount; c.commit(); print(f'{u}: password reset={n}, sessions ended={s}')" maria
```
A password that is too short stops it before anything changes
(`ValueError: password must be at least 12 characters`).

### Change a role

Takes effect on that person's next request, without signing them out. The role must be `viewer`,
`analyst` or `admin`; anything else is refused by the database:
```powershell
python -c "import sqlite3,sys; c=sqlite3.connect('data/securecode_gate.db'); n=c.execute('UPDATE users SET role=? WHERE username=?', (sys.argv[2], sys.argv[1])).rowcount; c.commit(); print('role changed', n)" maria viewer
```

### Sign everyone out

```powershell
python -c "import sqlite3; c=sqlite3.connect('data/securecode_gate.db'); n=c.execute('DELETE FROM sessions').rowcount; c.commit(); print('sessions ended:', n)"
```

### What was checked

With a user `maria` signed in to the running server:

| Command | Result |
|---|---|
| Lock only the `users` row (without ending sessions) | her open session kept working (200), which is why the command does both |
| Lock and sign out | open session 401; sign-in with the right password 423 `ACCOUNT_LOCKED`, with a wrong one 401 |
| Reset password (the prompt answered by a script) | old session 401, old password 401, new password 200; a short password refused, nothing changed |
| Change role analyst → viewer | the same session reported `viewer` and was refused the admin API (403) |
| Role `root` | refused: `CHECK constraint failed` |
| Unlock, list users, sign everyone out, back up, export (15 events) | as described |
| Deleting from `audit_events` | refused: `audit log is append-only` |
