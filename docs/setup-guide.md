# SecureCode Gate — Setup Guide

How to set up SecureCode Gate on a fresh Windows or Linux laptop with VS Code, run it, test it,
reset it, and recover after a crash. Owner: Rayan Ahmad Khan.

Every Windows command below was run on a fresh clone (Windows 11, PowerShell 5.1, Python 3.12) on
2026-11-27. The Linux commands are the standard equivalents. The install-and-test steps run on Ubuntu
in CI for every pull request; the others were not run by hand on Linux (see
[What was verified](#what-was-verified)).

Contents: [Requirements](#1-requirements) · [Get the code](#2-get-the-code-and-open-it-in-vs-code) ·
[Virtual environment](#3-create-the-virtual-environment) · [.env](#4-configure-env) ·
[Users](#5-create-the-first-users) · [Run](#6-run-the-server) · [Tests](#7-run-the-tests) ·
[Reset](#8-reset-the-database) · [Recovery after a crash](#9-recovery-after-a-crash) ·
[Troubleshooting](#10-troubleshooting)

## 1. Requirements

| Tool | Version | Needed for |
|---|---|---|
| Python | 3.11 or newer | everything |
| Git | any recent | getting the code |
| VS Code + the **Python** extension (`ms-python.python`) | recent | editing, running, debugging |
| Node.js | recent LTS (checked with 24) | optional: the JavaScript tests in `tests/js/` (skipped without it) |

About 400 MB of disk for the virtual environment. No Docker, no database server: the database is a
single SQLite file.

## 2. Get the code and open it in VS Code

```powershell
git clone https://github.com/RayanAhmadKhan/securecode-gate.git
cd securecode-gate
code .
```
(The repository is private: Git asks you to sign in to GitHub the first time.)

In VS Code, open the integrated terminal with **Terminal → New Terminal**. All commands below run
there, from the project root.

## 3. Create the virtual environment

**Windows (PowerShell)**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```
If `Activate.ps1` is blocked ("running scripts is disabled"), run this once and try again:
```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

**Linux (bash)**
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

The install takes one to two minutes. Then point VS Code at the environment: press
**Ctrl+Shift+P → Python: Select Interpreter** and pick the one in `.venv`. New VS Code terminals
then activate it automatically; your prompt starts with `(.venv)`.

## 4. Configure `.env`

```powershell
Copy-Item .env.example .env      # Windows
```
```bash
cp .env.example .env             # Linux
```

Open `.env` in VS Code and set the three seed passwords (at least 12 characters each, at most
72 bytes):
```
SCG_SEED_ADMIN_PASSWORD=...
SCG_SEED_ANALYST_PASSWORD=...
SCG_SEED_VIEWER_PASSWORD=...
```

Use letters, digits and `- _ . @ !` in these passwords. Avoid spaces, `#`, `$` and quotes: the `.env`
reader cuts a value at ` #` and replaces `${...}` with environment variables, even inside quotes
(both checked).

Everything else in `.env` is optional and already has a safe default (the values shown in
`.env.example`). A wrong value, such as `SCG_LOCKOUT_MINUTES=0`, stops the server at startup
with a message naming the variable, so a typo can't switch a protection off. `.env` is
git-ignored: never commit it.

| Setting | Default | Meaning |
|---|---|---|
| `SCG_DB_PATH` | `data/securecode_gate.db` | the database file (relative paths are from the project root) |
| `SCG_UPLOAD_TMP_DIR` | `tmp/uploads` | where uploads are unpacked during a scan; emptied after every scan |
| `SCG_MAX_ZIP_BYTES` / `SCG_MAX_UNCOMPRESSED_BYTES` / `SCG_MAX_ZIP_ENTRIES` / `SCG_MAX_COMPRESSION_RATIO` | 10 MB / 50 MB / 2000 / 100 | upload limits |
| `SCG_SESSION_IDLE_MINUTES` / `SCG_SESSION_ABSOLUTE_HOURS` | 30 / 8 | sign-in lifetime |
| `SCG_LOCKOUT_THRESHOLD` / `SCG_LOCKOUT_MINUTES` | 5 / 15 | lock an account after this many wrong passwords, for this long |
| `SCG_COOKIE_SECURE` | `auto` | `auto` sets the cookie's Secure flag unless you browse to `localhost`/`127.0.0.1` |
| `SCG_LOGIN_RATE_LIMIT_PER_MINUTE` / `SCG_SCAN_RATE_LIMIT_PER_MINUTE` / `SCG_EXPORT_RATE_LIMIT_PER_MINUTE` | 5 / 10 / 30 | per IP+username / per user / per user |

## 5. Create the first users

```powershell
python scripts/seed_users.py
```
Expected output:
```
admin: created
analyst: created
viewer: created
```
This creates the database and the accounts `admin`, `analyst` and `viewer` with the passwords from
`.env`. Running it again is safe: existing accounts are left alone (`admin: exists`) and passwords
are never changed. If a password is missing or too short, it stops before writing anything,
for example `error: SCG_SEED_VIEWER_PASSWORD: password must be at least 12 characters`.

Further accounts are created by an admin in the portal (see the [admin guide](admin-guide.md#2-users)).

## 6. Run the server

```powershell
uvicorn backend.app.main:app --reload
```
Wait for `Application startup complete.`, then open **http://127.0.0.1:8000** and sign in as one of
the seeded users. `--reload` restarts the server when you save a code file; leave it out for a
demo.

**Stop the server with Ctrl+C in its terminal.** That stops all of its processes; the log ends
with `Stopping reloader process`. Don't end it from Task Manager: with `--reload`, killing only the
first process leaves the worker running in the background (found while writing this guide).

Run **one server process** per database: don't use uvicorn's `--workers` option, and don't start a
second server on the same `data/securecode_gate.db`. On startup, every server process treats
unfinished scans as interrupted and deletes their upload folders (section 9). So a second process,
or a worker that uvicorn restarts, would fail another process's running scans (checked: with
`--workers 2`, each worker runs that startup).

## 7. Run the tests

```powershell
python scripts/make_malicious_zips.py      # once: builds the 12 malicious test ZIPs (git-ignored)
pytest -q
```
Expected: everything passes, about two minutes (`942 passed, 2 skipped` when this was written;
the count grows as tests are added). The skipped tests need to create symlinks, which Windows
only allows with admin rights or Developer Mode; they run on Linux and in CI. With Node.js installed, `pytest` also runs the
JavaScript tests.

Useful variations:
```powershell
pytest -q tests/test_auth_api.py                 # one file
pytest -q -k suppress                            # tests whose name contains "suppress"
pytest -q --cov=backend --cov-report=term        # with coverage (CI requires at least 70 %)
python scripts/run_eval.py --output eval.md      # engine precision/recall/latency (docs/evaluation.md is the committed copy)
```

The tests never touch your `data/` folder or `.env`: each test uses its own temporary database.

## 8. Reset the database

This deletes **all** users, scans, findings, rule versions and the audit log. Back it up first if
any of that matters (section 9).

1. Stop the server (Ctrl+C).
2. Delete the database and create the users again:

```powershell
Remove-Item data\securecode_gate.db          # Windows
python scripts/seed_users.py
```
```bash
rm data/securecode_gate.db                   # Linux
python scripts/seed_users.py
```
3. Start the server. Rule configuration version 1 (all rules on, default severities) is created
   automatically the first time it is needed.

## 9. Recovery after a crash

If the server stops abruptly (closed laptop lid, killed process, power cut), just start it again.
On startup it:

- marks every scan that was still running as `failed` / `INTERNAL_ERROR`, audited as `scan.failed`
  with "interrupted by a server restart" (the log says `marked 1 interrupted scan(s) as failed`);
- deletes the uploaded code those scans left in `tmp/uploads/` (the log says
  `removed 1 upload folder(s) left behind by an earlier crash`). Before this release, the code
  stayed on disk until someone deleted it.

Nothing else is lost: users, finished scans, findings, suppressions, rule versions and the audit log
are written to the database as they happen. The person whose scan was interrupted sees it as
failed and simply uploads again.

**Check the database** if the machine itself crashed:
```powershell
python -c "import sqlite3; print(sqlite3.connect('data/securecode_gate.db').execute('PRAGMA integrity_check').fetchone()[0])"
```
It prints `ok` for a healthy database.

**Back up** (safe while the server is running):
```powershell
python -c "import sqlite3; s=sqlite3.connect('data/securecode_gate.db'); d=sqlite3.connect('data/backup.db'); s.backup(d); d.close(); print('backup written')"
```

**Restore** a backup: stop the server, keep the damaged file for analysis, copy the backup in,
start the server.
```powershell
Copy-Item data\securecode_gate.db data\damaged.db
Copy-Item data\backup.db data\securecode_gate.db -Force
```
```bash
cp data/securecode_gate.db data/damaged.db
cp data/backup.db data/securecode_gate.db
```

## 10. Troubleshooting

| Problem | Fix |
|---|---|
| `Activate.ps1 cannot be loaded because running scripts is disabled` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then activate again. |
| `python` not found, or the wrong version (Windows) | Use the launcher: `py -3.12 -m venv .venv`. |
| `No module named 'backend'` | Run commands from the project root (the folder with `requirements.txt`). |
| `No module named uvicorn` / `pytest` | The venv isn't active: run the activate command from section 3 (prompt shows `(.venv)`). |
| `error: SCG_SEED_..._PASSWORD is not set` | Set the three seed passwords in `.env` (section 4). |
| Server won't start: `... must be > 0` or `must be an integer` | Fix that variable in `.env`, or delete the line to use the default. |
| Port 8000 already in use | Another server is still running. Stop it with Ctrl+C in its terminal, or start this one on another port: `uvicorn backend.app.main:app --reload --port 8001`. To find leftover servers on Windows: `Get-CimInstance Win32_Process \| Where-Object { $_.CommandLine -match 'uvicorn\|spawn_main' } \| Select-Object ProcessId, CommandLine`, then `taskkill /T /F /PID <id>` for each. On Linux: `pkill -f uvicorn`. |
| Sign-in says "Too many attempts" (429) | Login is limited to 5 tries per minute per IP and username. Wait a minute; restarting the server also clears the counters. |
| Sign-in says the account is locked (423) | 5 wrong passwords lock it for 15 minutes, and an admin may have disabled it. Wait, or ask an admin: **Admin → Users → Enable…** ([admin guide](admin-guide.md#manage-accounts)). If no admin can sign in, see the [incident commands](admin-guide.md#incident-commands). |
| Another device can't reach the portal, or can't stay signed in | The server only listens on this machine (127.0.0.1). For a LAN demo, start it with `--host 0.0.0.0`. Then, because the address isn't localhost, `auto` marks the session cookie `Secure` (checked), and browsers won't send it over plain HTTP. Set `SCG_COOKIE_SECURE=false` for the demo only; for anything real, put HTTPS in front. |
| A test fails right after `git pull` | `python -m pip install -r requirements.txt` (pinned versions may have changed), and `python scripts/make_malicious_zips.py`. |

## What was verified

On 2026-11-27, on a fresh clone, Windows 11, PowerShell 5.1, Python 3.12.10, Node 24:

| Step | Result |
|---|---|
| Clone, venv, `pip install -r requirements.txt` | about 100 s; imports work |
| Seeding: missing password, short password, success, run again | clear errors; `created`; `exists` |
| `make_malicious_zips.py`, `pytest -q` | 12 ZIPs; 939 passed, 1 skipped in about 2 minutes on `main` (942 passed, 2 skipped with this release's new tests) |
| `uvicorn backend.app.main:app --reload`, signing in, the admin API | works on http://127.0.0.1:8000 |
| Ctrl+C | all three server processes stop |
| Server killed mid-scan, then restarted | before the fix in this release: scan marked failed, but 151 uploaded files left in `tmp/uploads/`; with the fix: scan marked failed and the folder removed |
| Backup while running, integrity check, restore, reset and re-seed | all work |
| `.env` special characters | ` #` cuts a value; `${...}` is expanded even in single quotes |
| `py -3.12`, `--port 8001`, `pytest` on one file and with `-k` | all work |
| Session cookie on `127.0.0.1` / `localhost` / a LAN address | not Secure / not Secure / Secure |

Linux: `python -m pip install -r requirements.txt`, `python scripts/make_malicious_zips.py` and
`pytest` run on Ubuntu with Python 3.11 in CI for every pull request. `source .venv/bin/activate`,
`cp`, `rm`, `pkill` and the server itself were not run on Linux for this guide.
