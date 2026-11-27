# SecureCode Gate — User Guide

For **analysts** (who upload projects, review findings, suppress false alarms and export reports)
and **viewers** (who read scans and findings). Owner: Dawood Shahzad. Admins also need the
[admin guide](admin-guide.md).

The screenshots come from the demo project in `fixtures/demo/`, captured on 2026-11-27 while the
[demo script](demo-script.md) was run in a real browser.

Contents: [Roles](#1-what-each-role-can-do) · [Signing in](#2-signing-in) ·
[Scan history](#3-scan-history) · [Uploading](#4-uploading-a-project-analyst) ·
[Reading a scan](#5-reading-a-scan) · [Suppressing](#6-suppressing-a-finding-analyst) ·
[Exporting](#7-exporting-a-report-analyst) · [Viewers](#8-using-the-portal-as-a-viewer) ·
[Messages](#9-messages-and-what-to-do)

## 1. What each role can do

| | Viewer | Analyst | Admin |
|---|:-:|:-:|:-:|
| See all scans, findings and their evidence | ✓ | ✓ | ✓ |
| Upload a project | | ✓ | ✓ |
| Suppress a finding | | ✓ | ✓ |
| Export JSON / SARIF reports | | ✓ | ✓ |
| Reopen a suppressed finding, change rules, read the audit log, create users | | | ✓ |

Buttons you can't use are hidden, but the server checks every request anyway: hiding a button is a
convenience, not the protection.

## 2. Signing in

Open the portal (locally **http://127.0.0.1:8000**) and sign in with the account an admin gave
you.

![Sign-in page](screenshots/guide-01-sign-in.png)

- After **5 wrong passwords** the account is locked for 15 minutes. Sign-in is also limited to 5
  tries a minute.
- You stay signed in for up to **8 hours**, or until **30 minutes** without activity. After that
  you're asked to sign in again.
- **Sign out** is at the top right. On a shared computer, always sign out.
- If you open the sign-in page while you're signed in, it takes you straight to the scan history.

## 3. Scan history

**Dashboard** lists every scan, newest first: when, the file, its status, the number of open
findings per severity, and how long it took. Analysts see a **New scan** button.

![Scan history](screenshots/guide-08-history.png)

- **Status**: `completed`, `rejected` (the upload broke a safety rule; the reason is shown), or
  `failed` (something went wrong on the server, or it restarted during the scan).
- **Filter** by status or part of the file name, then **Apply filters**. **Clear** shows everything
  again.
- **Details** opens a scan.

The counts let you compare uploads side by side. Above, the fixed version of the shop has no
findings, the original has 2 critical, 8 high and 3 medium, and the malicious copy was refused.

## 4. Uploading a project (analyst)

**Upload** (or **New scan**), choose a ZIP of your project, then **Upload and scan**.

![Upload page](screenshots/guide-03-upload-safe.png)

What can be uploaded:
- a `.zip` file of at most **10 MB**, unpacking to at most **50 MB** and **2,000 files**;
- `.py`, `.js`, `.mjs` and `.cjs` files are scanned. Everything else is counted as "Other files
  (ignored)".

Most scans take well under a second. The result appears below the form, with **View findings**:

![Upload result](screenshots/guide-04-upload-result.png)

**Your code isn't kept.** The ZIP is unpacked into a temporary folder, scanned (never run), and
deleted. Only the findings, with short snippets that have secrets removed, and the ZIP's SHA-256
are stored.

A ZIP that breaks a safety rule is refused before anything is unpacked, with the reason and a code:

![Rejected upload](screenshots/guide-07-upload-rejected.png)

The codes are listed under [Messages](#9-messages-and-what-to-do). A rejected upload still appears
in the history, so it can be traced.

## 5. Reading a scan

![Scan page](screenshots/guide-05-scan-findings.png)

**Summary cards**: open findings per severity, and how many are suppressed.

**Scan information**:
- the file, its size and its SHA-256: the same ZIP always has the same SHA-256, so you can tell
  repeat uploads apart from changed ones;
- files analysed and ignored;
- the **rule config version** it ran with: when an admin changes the rules, earlier scans keep
  their own version and results.

**Files not analysed** (only shown when there are some): source files that couldn't be scanned,
and why. For example, a syntax error, not UTF-8, larger than 1 MB, or taking too long. Problems in
those files are **not** in the findings, so look at them by hand.

**Findings** are sorted by severity. Filter by **severity**, **confidence**, **rule** or
**status** (open or suppressed).

- **Severity** (critical, high, medium, low) is how bad the problem would be. It comes from the rule,
  and an admin can change it.
- **Confidence** (high, medium, low) is how sure the scanner is. For example, `eval()` on data from
  a web request is high; on a plain variable, medium; on a constant string, often not reported at
  all. [rules.md](rules.md) explains every rule and its confidence.

**Details** opens a finding:

![Finding details](screenshots/guide-06-finding-details.png)

- the **snippet**: the flagged line, with secrets replaced by `[REDACTED]`;
- **Why**: what exactly was found, and **How to fix**;
- location (file, line, column), rule, CWE, the rule config version and the **fingerprint**, which
  identifies this code in later scans;
- **Evidence**: the facts the decision was based on, such as how the value was built and where it
  came from. Use them to judge whether it's a real problem.

## 6. Suppressing a finding (analyst)

Suppress a finding when you're sure it isn't a problem (a false positive) or the risk is accepted.
Open its **Details** and choose **Suppress…**:

![Suppress dialog](screenshots/guide-09-suppress-dialog.png)

1. Write a **reason** of 10–500 characters that a colleague could check. "MD5 only names cache
   files; no security use" is good; "false positive" is not.
2. Tick the confirmation, then **Suppress finding**.

![A suppressed finding](screenshots/guide-10-suppressed.png)

What it does:
- the finding moves out of the severity counts into **Suppressed**, showing who suppressed it,
  when and why;
- it stays suppressed in **later scans of the same code**, even if the code moves to another line.
  If the flagged line itself changes, or the file is renamed, it comes back as a new finding to
  review;
- it is recorded in the audit log. Only an **admin** can reopen it.

## 7. Exporting a report (analyst)

**Export JSON** or **Export SARIF** at the top of a scan downloads a report of that scan:

![Export](screenshots/guide-11-export.png)

- **JSON**: the scan, its summary and every finding with its evidence and suppression. Use it for
  your own scripts and records.
- **SARIF 2.1.0**: the standard format for static-analysis results. GitHub code scanning, VS Code's
  SARIF Viewer and many CI tools can import it. Suppressed findings carry their justification.
- The file is named `securecode-gate-<scan id>.json` / `.sarif`. Snippets are redacted again when
  the report is built: in the demo, the payment key appears in neither file.
- Only completed scans can be exported. Each export is recorded in the audit log, and you can
  export up to 30 reports a minute.

A report is a map of where your code can be attacked. Share it only with the people who will fix the
problems; see [limitations and ethics](limitations-and-ethics.md#5-using-it-responsibly).

## 8. Using the portal as a viewer

Viewers can read everything an analyst can: the history, every scan, every finding and its details.

![Scan history as a viewer](screenshots/guide-15-viewer-history.png)

There is no **New scan** button, and a scan page has no export buttons and no **Suppress…**:

![Scan page as a viewer](screenshots/guide-16-viewer-scan.png)

Opening the upload page explains that it needs an analyst account:

![Upload page as a viewer](screenshots/guide-17-viewer-upload.png)

If you need to upload or export, ask an admin for an analyst account. Asking the server directly
doesn't get round it: the request is refused with `FORBIDDEN` and recorded in the audit log.

## 9. Messages and what to do

| Code | What you see | What to do |
|---|---|---|
| `UPLOAD_NOT_ZIP` | That file isn't a ZIP archive. | Upload a real `.zip` (renaming another file doesn't work; the content is checked). |
| `UPLOAD_TOO_LARGE` | The file is too large. ZIPs must be 10 MB or less (50 MB uncompressed). | Leave out `node_modules/`, virtual environments, build output and data files. |
| `ZIP_TOO_MANY_FILES` | The ZIP contains too many files (the limit is 2,000). | Same: zip only your source code. |
| `ZIP_BOMB_SUSPECTED` | …expands to a suspiciously large size (possible zip bomb). | An entry compresses more than 100:1. Leave out huge generated or data files. |
| `ZIP_PATH_TRAVERSAL` | …contains unsafe file paths (like ../ or absolute paths). | Re-create the ZIP from the project folder; never upload a ZIP you got from someone you don't trust. |
| `ZIP_SYMLINK` | …contains symbolic links. | Zip without links (for example `zip -r -y` keeps them; leave out `-y`). |
| `ZIP_CORRUPT` | The ZIP file is damaged and couldn't be read. | Create it again. |
| `NO_SUPPORTED_FILES` | The ZIP has no Python or JavaScript files to scan. | Check you zipped the right folder. |
| `RATE_LIMITED` | Too many attempts. Please wait a moment and try again. | Up to 10 uploads and 30 exports a minute; wait a minute. |
| `AUTH_REQUIRED` | Your session has ended. Please sign in again. | Sign in again. |
| `ACCOUNT_LOCKED` | This account is locked. Try again later, or ask an administrator. | After 5 wrong passwords it unlocks by itself in 15 minutes. If it is still locked after that, an admin has disabled it: ask an admin. |
| `FORBIDDEN` | You don't have permission to do that. | Your role can't do this; ask an admin. |
| `INTERNAL_ERROR` | Something went wrong on the server. Please try again later. | Try again; if it keeps happening, tell an admin (the server log has the details). |
