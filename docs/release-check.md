# SecureCode Gate — Release Checks

Each release is checked the same way before it is tagged: a fresh clone in a temporary folder, set
up by following the [setup guide](setup-guide.md) exactly, every test, the evaluation, and the whole
[demo](demo-script.md) in a real browser. The newest check comes first.

## v1.1 release check

v1.1 adds confirmed, audited account management for admins (#28, #29). Ghulam Dastgir ran the check
on 2026-11-27 on `main` at `d00277e`, in a fresh clone (`E:\scg-scratch\release11`), with the same
machine and tools as v1.0 below.

**Result: passed.** The log, unedited (the seed passwords were written into `.env` and are not logged):

```text
== 2026-11-27T22:56:26.1628420+05:00 v1.1 release check
commit: d00277e Merge pull request #29 from RayanAhmadKhan/feat/frontend-user-admin
install: 88 s, Python 3.12.10
--- python scripts/seed_users.py
admin: created
analyst: created
viewer: created
--- python scripts/make_malicious_zips.py
valid_control.zip                   263 bytes  -> accepted
--- pytest -q
1044 passed, 2 skipped, 1 warning in 114.67s (0:01:54)
--- python scripts/run_eval.py --output E:\scg-scratch\release11\eval.md
latency: mean 1.7 ms, p95 3.5 ms
wrote E:\scg-scratch\release11\eval.md
| **Overall** | **74** | **0** | **0** | **1.00** | **1.00** |
| **Overall** | **74** | **3** | **7** | **0.96** | **0.91** |
8000 free: True
--- python -m pytest -q tests/test_demo_flow.py
5 passed, 1 warning in 0.85s
--- Remove-Item data\securecode_gate.db
--- python scripts/seed_users.py
admin: created
analyst: created
viewer: created
--- python scripts/make_demo_zips.py
shop-fixed.zip         4994 bytes
shop.zip               4564 bytes
shop-malicious.zip     4774 bytes
sha256 shop.zip: 9a367a8d6afac1cc8eccba5829d40713243450daee3d435757ec2bd3894cd511
--- uvicorn backend.app.main:app
server serving: 200
--- demo in the browser: 20 checks passed; JS errors: none
--- account management in the browser: 24 checks passed, 0 failed; JS errors: none
suppressed findings: [(1, 'PY005', 'corner-shop/backend/cache.py'), (2, 'PY005', 'corner-shop/backend/cache.py')]
audit actions: ['access.denied', 'config.change', 'finding.suppress', 'login.failure', 'login.success', 'logout', 'report.export', 'scan.completed', 'scan.rejected', 'scan.submit', 'user.create', 'user.disable', 'user.enable', 'user.password_reset', 'user.role_change']
audit append-only: yes - audit log is append-only
uploaded code left in tmp/uploads: 0 files
server stopped; server processes left: 0
```

- **Tests and evaluation:** the suite and the evaluation match v1.0's results plus the new tests.
  `shop.zip` has the same SHA-256 as at v1.0, so the demo ZIPs are unchanged.
- **The demo:** it ran as in v1.0 (20 checks; the one script-selector `FAIL` described under v1.0
  recurred, and the database line above confirms the suppression is on the right finding).
- **Account management, in the browser:** an admin creates `maria` through the confirmation dialog,
  then disables, enables, changes the role and resets the password of her account. A separate HTTP
  client acting as maria checked each real effect:
  - disabling ended her open session at once, and sign-in then gave 423;
  - a role change applied to her same session;
  - a password reset ended her session and the old password;
  - every `user.*` action is in the audit log, and neither password is;
  - the buttons have accessible names, and there is no horizontal overflow at 375 px.

  Screenshots: [guide-20 to guide-24](screenshots/README.md#account-management-guide-20-to-guide-24).

## v1.0 release check

The final check before tagging v1.0. Ghulam Dastgir followed the [setup guide](setup-guide.md)
exactly, in a **fresh clone in a temporary folder** (`E:\scg-scratch\release`) on 2026-11-27. He ran
every test and the evaluation, then ran the whole [demo](demo-script.md) in a real browser.

| | |
|---|---|
| Code checked | `main` at `06327ec` (all feature, integration and documentation PRs up to #26 merged) |
| Machine | Windows 11, PowerShell 5.1, Python 3.12.10, Node 24.18.0, Microsoft Edge (headless) |
| Result | **Passed**: every step below |

### 1. Setup and tests

The commands are those in [setup guide §2–7](setup-guide.md#2-get-the-code-and-open-it-in-vs-code).
The three seed passwords were written into `.env`; they are not logged. The log, unedited:

```text
== 2026-11-27T21:45:30.7125068+05:00 release check
commit: 06327ec Merge pull request #26 from RayanAhmadKhan/docs/user-guide-and-demo
install: 67 s, python Python 3.12.10
--- python scripts/seed_users.py
admin: created
analyst: created
viewer: created
--- python scripts/make_malicious_zips.py
valid_control.zip                   263 bytes  -> accepted
--- pytest -q
1003 passed, 2 skipped, 1 warning in 75.29s (0:01:15)
(took 78 s)
--- python scripts/run_eval.py --output E:\scg-scratch\release\eval.md
latency: mean 1.6 ms, p95 3.0 ms
wrote E:\scg-scratch\release\eval.md
| **Overall** | **74** | **0** | **0** | **1.00** | **1.00** |
| **Overall** | **74** | **3** | **7** | **0.96** | **0.91** |
```

- The 2 skipped tests create symlinks, which Windows only allows with admin rights. They run and
  pass on Linux in CI.
- The evaluation reproduces the committed [evaluation.md](evaluation.md) exactly: core set
  precision and recall 1.00; full set 0.96 / 0.91. Only the latency differs, as expected.

### 2. The demo

The preparation commands are those in
[demo script, "Before the demo"](demo-script.md#before-the-demo-10-minutes-before), with the server on
port 8000:

```text
8000 free: True
--- python -m pytest -q tests/test_demo_flow.py
5 passed, 1 warning in 0.70s
--- Remove-Item data\securecode_gate.db
--- python scripts/seed_users.py
admin: created
analyst: created
viewer: created
--- python scripts/make_demo_zips.py
shop-fixed.zip         4994 bytes
shop.zip               4564 bytes
shop-malicious.zip     4774 bytes
sha256 shop.zip: 9a367a8d6afac1cc8eccba5829d40713243450daee3d435757ec2bd3894cd511
--- uvicorn backend.app.main:app
server pid 39640 serving: 200
```

**Deterministic demo ZIPs.** `shop.zip` has the same SHA-256 as the copy built in Dawood's own clone
(`9a367a8d…cd511`), so the ZIPs really are byte-identical between checkouts (#26).

The whole demo was then driven through the real UI in headless Edge: signing in, uploading,
dialogs, downloads, and the viewer typing the API URL. Each step was checked:

```text
PASS shop-fixed.zip: no findings
PASS shop.zip result shows 2 critical, 8 high, 3 medium
PASS 13 findings listed
PASS GEN001 detail shows [REDACTED], not the key
PASS shop-malicious.zip rejected with ZIP_PATH_TRAVERSAL
PASS history: malicious rejected, shop completed, fixed completed
PASS suppress dialog names the cache.py finding
PASS summary shows 1 suppressed
PASS two reports downloaded
PASS neither report contains the payment key; both contain [REDACTED]
PASS SARIF carries the suppression justification
PASS rule configuration is now version 2
PASS rescan used rule config version 2
FAIL the suppression carried over to the cache.py finding only
PASS rescan: 1 critical, 7 high, 2 medium, 1 suppressed
PASS audit shows the config change with its note
PASS viewer has no New scan button
PASS viewer sees no export or suppress
PASS upload page says viewers can't upload
PASS viewer opening /api/admin/audit gets 403 FORBIDDEN
PASS audit shows the viewer's denied request
JS errors: none
```

The one `FAIL` is in the checking script, not the product. Its CSS selector for table rows matches
nothing, so it never sees the row it looks for. The same fact was checked directly in the database
after the demo, and holds:

```text
--- demo in the browser: 20 checks passed; JS errors: none
uploaded code left in tmp/uploads: 0 files
server stopped; 8000 listening: False
suppressed findings: [(1, 'PY005', 'corner-shop/backend/cache.py'), (2, 'PY005', 'corner-shop/backend/cache.py')]
audit actions: ['access.denied', 'config.change', 'finding.suppress', 'login.success', 'logout', 'report.export', 'scan.completed', 'scan.rejected', 'scan.submit', 'user.create']
audit append-only: yes - audit log is append-only
server processes left: 0
```

(A first attempt at that database check, typed inline in PowerShell, failed on shell quoting before
it ran. It was rerun from a script file, with the output above.)

### 3. Conclusion

Following only the setup guide, a fresh clone installs in about a minute, passes every test, and
reproduces the published evaluation. The demo then runs end to end with the exact numbers in the
demo script, the payment key never leaves the server, the suppression goes to the right finding,
every step is audited and the audit log refuses deletion, and no uploaded code is left on disk.

v1.0 is tagged on the `main` commit that adds this check and the [final report](report.md).
