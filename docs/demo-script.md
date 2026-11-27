# SecureCode Gate — Demo Script

A 14-minute live demo: safe sample → seeded vulnerable sample → malicious variant rejected →
compare in history → suppress → export a sanitised report → admin changes a threshold → rescan →
traceability in the audit log → viewer denied and logged. Owner: Dawood Shahzad.

Every step and number below was checked by running the whole demo in a real browser on
2026-11-27, and the same story runs in CI as `tests/test_demo_flow.py`. If that test passes, the
numbers on this page are still right.

**Roles**: one person drives (the **driver**), one talks (the **presenter**). They can be the same
person. Times are cumulative; the clicks take about 30 seconds in total, the rest is talking.

## Before the demo (10 minutes before)

On the demo laptop, from the project root, with the virtual environment active
([setup guide](setup-guide.md)):

```powershell
python -m pytest -q tests/test_demo_flow.py      # must say "5 passed": the demo still works
Remove-Item data\securecode_gate.db              # start from an empty history (skip if it doesn't exist)
python scripts/seed_users.py                     # admin / analyst / viewer, passwords from .env
python scripts/make_demo_zips.py                 # builds the three ZIPs in fixtures\demo\
uvicorn backend.app.main:app                     # no --reload for a demo
```

Then:
- [ ] Open **http://127.0.0.1:8000** in a browser, at a zoom level the room can read (125% works well
      on a projector). Close other tabs.
- [ ] Have the three passwords from `.env` at hand (not on screen).
- [ ] Open `fixtures\demo\` in File Explorer: `shop-fixed.zip`, `shop.zip`, `shop-malicious.zip`.
- [ ] Optional, for step 6: VS Code open on an empty window, to show the downloaded report.

The demo project is a small "Corner Shop": a Python Flask API plus some browser and Node.js code.
`shop.zip` has 13 deliberate problems covering all 11 rules. `shop-fixed.zip` is the same code
written safely. `shop-malicious.zip` is `shop.zip` with one extra entry named
`../../../etc/cron.d/shop-update`.

## The demo

### 0:00 — Introduction (1 min)

**Say**: "SecureCode Gate checks Python and JavaScript projects for dangerous coding patterns
before they ship. You upload a ZIP, the server unpacks it safely, reads the code without running
it, and reports each problem with its line, how severe it is, how confident the scanner is, and how
to fix it. Three roles: analysts scan, viewers read, admins configure and audit."

### 1:00 — Sign in as the analyst (0.5 min)

**Do**: sign in as `analyst`.

**See**: an empty scan history and a **New scan** button.

### 1:30 — Safe sample (1 min)

**Do**: **Upload** → choose `shop-fixed.zip` → **Upload and scan**.

**See**: "Scan completed · Files analysed 7 · Findings: No findings".

**Say**: "This is a clean version of our shop. Parameterised SQL, no shell, JSON instead of pickle,
the API key from the environment. Nothing to report. The ZIP was unpacked into a temporary folder,
scanned and deleted: we never keep the code."

### 2:30 — Seeded vulnerable sample (2.5 min)

**Do**: choose `shop.zip` → **Upload and scan** → **View findings**.

**See**: **2 critical, 8 high, 3 medium**; 13 findings, sorted by severity.

**Say**, pointing at:
- **PY001 `app.py:27`, critical / high confidence**: "`eval()` on a request parameter: anyone can
  run Python on our server. High confidence, because the value comes straight from the web
  request."
- **JS001 `search.js:18`, critical / low confidence**: "Same kind of problem, `setInterval` with a
  string, but the string is a constant, so the scanner is much less sure it's exploitable. Remember
  this one."
- **Details** on **GEN001 `payments.py:7`**: "A hardcoded payment key. The snippet shows
  `[REDACTED]`: the key itself is never stored. The scanner explains why it flagged it (a strong
  secret name, a 24-character random-looking value) and how to fix it."

### 5:00 — Malicious variant rejected (1 min)

**Do**: **Upload** → `shop-malicious.zip` → **Upload and scan**.

**See**: "The ZIP was rejected because it contains unsafe file paths (like ../ or absolute paths).
Code: ZIP_PATH_TRAVERSAL".

**Say**: "Same project, plus one file whose name climbs out of the upload folder towards
`/etc/cron.d`. If we unpacked it naively, an attacker could plant a scheduled task on the server.
Every entry is checked before anything is written. Zip bombs, symlinks, oversized and corrupt files
are refused the same way."

### 6:00 — Compare in history (0.5 min)

**Do**: **Dashboard**.

**See**: three rows, newest first:
- `shop-malicious.zip`: **rejected**, `ZIP_PATH_TRAVERSAL`
- `shop.zip`: **completed**, 2 / 8 / 3 / 0
- `shop-fixed.zip`: **completed**, 0 / 0 / 0 / 0

**Say**: "Every attempt is kept and traceable, including the rejected one. The fixed and
vulnerable versions sit side by side."

### 6:30 — Suppress a false positive (1.5 min)

**Do**: **Details** on `shop.zip`. Find **PY005 `cache.py:13`** (MD5, medium confidence) →
**Details** → **Suppress…** → reason `MD5 only names cache files; no security use` → tick the
confirmation → **Suppress finding**.

**See**: Suppressed **1**, medium 2; the row shows "Suppressed by analyst … 'MD5 only names cache
files; no security use'".

**Say**: "MD5 is weak, but here it only turns a URL into a file name. An analyst can suppress it,
but only with a written reason, and it's audited. It stays suppressed in later scans of the same
code. If someone changes that line, it comes back for review. Only an admin can reopen it."

### 8:00 — Export a sanitised report (1 min)

**Do**: **Export JSON**, then **Export SARIF**. Optionally open the JSON file in VS Code and search
(Ctrl+F) for `pk9Fw`.

**See**: "JSON report downloaded." / "SARIF report downloaded."; the search finds nothing, but
`[REDACTED]` is there.

**Say**: "JSON for our own records; SARIF 2.1.0 for GitHub code scanning and other tools. The
suppression travels with its justification. The payment key is in neither file: secrets are
redacted before storage and again when the report is built."

### 9:00 — Admin changes a threshold (1.5 min)

**Do**: **Sign out** → sign in as `admin` → **Admin**. Set **Minimum confidence to report** to
**Medium**. Change note: `Demo: hide low-confidence findings` → **Review and save…** → tick "I
understand…" → **Save new version**.

**See**: "Saved. Rule configuration is now version 2."

**Say**: "Admins tune what's reported. Raising the minimum confidence drops the 'possibly
harmless' findings. Every change is a new version with a mandatory note, and old scans keep the
version they used, so results stay reproducible."

### 10:30 — Rescan (1 min)

**Do**: still as admin: **Upload** → `shop.zip` → **Upload and scan** → **View findings**.

**See**: **1 critical, 7 high, 2 medium, Suppressed 1**; "Rule config version 2"; the same SHA-256 as
before; the `cache.py` finding still suppressed.

**Say**: "Same ZIP, same hash, new rules. The two low-confidence findings are gone: the constant
`setInterval` string and the constant shell command. Our suppression carried over automatically.
The earlier scan still shows 13 findings under version 1."

### 11:30 — Traceability in the audit log (1 min)

**Do**: **Admin** → **Audit log** → Action **config.change** → **Apply filters** → **Show** on the
newest row. Then Action **All actions** → **Apply filters**.

**See**: who changed what (`min_confidence: low → medium`), when, and the note; then the whole
story: `scan.submit`, `scan.completed` (with rule version 2 and "suppressed by earlier decision:
1"), `finding.suppress`, `report.export`, `scan.rejected`, `login.success`.

**Say**: "Everything security-relevant is recorded, and the log is append-only: even the database
refuses to change or delete an entry."

### 12:30 — The viewer is denied, and it's logged (1.5 min)

**Do**: **Sign out** → sign in as `viewer`.
1. **Dashboard**: no **New scan** button. Open `shop.zip`: no export buttons, no **Suppress…**.
2. **Upload**: "Uploading needs an analyst account".
3. In the address bar, type `127.0.0.1:8000/api/admin/audit` and press Enter.

**See**: `{"error":{"code":"FORBIDDEN","message":"You do not have permission to perform this action."}}`

**Say**: "Hiding buttons is only cosmetic. Here the viewer goes around the page and asks the server
directly, and the server refuses."

**Do**: **Sign out** → sign in as `admin` → **Admin** → Audit log, Actor `viewer`, Outcome
**Denied** → **Apply filters**.

**See**: `access.denied` · viewer (viewer) · route `GET /api/admin/audit`; **Show** gives
`"reason": "role"`.

**Say**: "…and it's logged, with who, what, when and from where."

### 14:00 — Wrap-up (0.5 min)

**Say**: "Safe upload, eleven rules with explained findings, suppression with accountability,
sanitised reports, versioned rules and a complete audit trail, all enforced on the server. Its
limits are documented too: it doesn't follow data between functions, so a clean report isn't a
guarantee." ([limitations](limitations-and-ethics.md))

**End at about 14:30.** If time is short, cut the GEN001 details in step 2:30 and the VS Code part of
step 8:00 (about 1 minute).

## If something goes wrong

| Problem | What to do |
|---|---|
| The history isn't empty at the start | You skipped the reset. Carry on (the new rows are on top), or stop the server, run the reset and seed commands again, and restart. |
| Numbers differ from this page | You uploaded a different ZIP, or the rules were already changed. Check the file name and "Rule config version" on the scan page. If `tests/test_demo_flow.py` passed, the code is fine. |
| "Too many attempts" on sign-in | 5 sign-ins a minute per user: wait a minute, or restart the server, which clears the counters. |
| "Your session has ended" | Sign in again; nothing is lost. |
| Upload says "Too many attempts" | 10 uploads a minute per user; the demo uses 4. Wait a minute. |
| The file chooser shows no ZIPs | Run `python scripts/make_demo_zips.py`; they are in `fixtures\demo\`. |
| The page doesn't load | Is the server still running in its terminal? Start it again. Data is kept. |
| Port 8000 is taken | `uvicorn backend.app.main:app --port 8001` and open `127.0.0.1:8001`. |

## Rehearsal checklist

Run the demo twice before presenting, each time from the reset in "Before the demo":
- [ ] All numbers match this page (2 / 8 / 3, then 1 / 7 / 2 + 1 suppressed).
- [ ] The total time is between 12 and 15 minutes.
- [ ] The driver knows the three passwords without looking them up on screen.
- [ ] The presenter can answer: "Why is JS001 critical but low confidence?" (severity is about
      impact; confidence about evidence) and "What does it miss?" (values passed between functions;
      see [rules.md](rules.md)).
