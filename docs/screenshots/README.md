# Screenshots

Every screen of the portal, captured in headless Microsoft Edge against a local server with a fresh
database and the seeded `admin`, `analyst` and `viewer` accounts. Each screen was captured at 1280 px
and, where marked, at 375 px (phone). The same run checked headings, accessible names, contrast,
keyboard focus and horizontal overflow on every screen, with no problems left (see PR #22).

| # | Screen | Role | Desktop | Phone |
|---|---|---|---|---|
| 01 | Sign in | — | [01-login.png](01-login.png) | [mobile](01-login-mobile.png) |
| 02 | Sign in, wrong password | — | [02-login-error.png](02-login-error.png) | [mobile](02-login-error-mobile.png) |
| 03 | Scan history, empty | analyst | [03-dashboard-empty.png](03-dashboard-empty.png) | [mobile](03-dashboard-empty-mobile.png) |
| 04 | Upload | analyst | [04-upload.png](04-upload.png) | [mobile](04-upload-mobile.png) |
| 05 | Upload rejected (`ZIP_PATH_TRAVERSAL`) | analyst | [05-upload-rejected.png](05-upload-rejected.png) | [mobile](05-upload-rejected-mobile.png) |
| 06 | Upload completed | analyst | [06-upload-completed.png](06-upload-completed.png) | [mobile](06-upload-completed-mobile.png) |
| 07 | Scan findings (vulnerable sample) | analyst | [07-scan-findings.png](07-scan-findings.png) | [mobile](07-scan-findings-mobile.png) |
| 08 | Findings filter with no matches | analyst | [08-scan-filter-empty.png](08-scan-filter-empty.png) | [mobile](08-scan-filter-empty-mobile.png) |
| 09 | Suppress dialog | analyst | [09-suppress-dialog.png](09-suppress-dialog.png) | [mobile](09-suppress-dialog-mobile.png) |
| 10 | Scan with no findings (safe sample) | analyst | [10-scan-no-findings.png](10-scan-no-findings.png) | [mobile](10-scan-no-findings-mobile.png) |
| 11 | Scan with files not analysed | analyst | [11-scan-skipped-files.png](11-scan-skipped-files.png) | [mobile](11-scan-skipped-files-mobile.png) |
| 12 | Scan history | analyst | [12-dashboard.png](12-dashboard.png) | [mobile](12-dashboard-mobile.png) |
| 13 | Unknown scan | analyst | [13-scan-not-found.png](13-scan-not-found.png) | [mobile](13-scan-not-found-mobile.png) |
| 14 | Scan history while loading (slow network) | analyst | [14-dashboard-loading.png](14-dashboard-loading.png) | |
| 15 | Scan history, read-only | viewer | [15-dashboard-viewer.png](15-dashboard-viewer.png) | |
| 16 | Scan findings, read-only (no suppress/export) | viewer | [16-scan-viewer.png](16-scan-viewer.png) | |
| 17 | Upload denied | viewer | [17-upload-viewer.png](17-upload-viewer.png) | |
| 18 | Admin denied | viewer | [18-admin-viewer.png](18-admin-viewer.png) | |
| 19 | Rules, audit log and user creation | admin | [19-admin-rules.png](19-admin-rules.png) | [mobile](19-admin-rules-mobile.png) |

## User guide and demo (`guide-*.png`)

Captured while the [demo script](../demo-script.md) was run step by step in headless Edge (1280 px)
with the demo project from `fixtures/demo/`. Used by the [user guide](../user-guide.md).

| # | Screen | Role | Demo step |
|---|---|---|---|
| 01 | [Sign-in page](guide-01-sign-in.png) | analyst | 1:00 |
| 02 | [Empty scan history](guide-02-history-empty.png) | analyst | 1:00 |
| 03 | [Safe sample: no findings](guide-03-upload-safe.png) | analyst | 1:30 |
| 04 | [Vulnerable sample: upload result](guide-04-upload-result.png) | analyst | 2:30 |
| 05 | [Scan page with 13 findings](guide-05-scan-findings.png) | analyst | 2:30 |
| 06 | [Finding details: GEN001, redacted](guide-06-finding-details.png) | analyst | 2:30 |
| 07 | [Malicious variant rejected](guide-07-upload-rejected.png) | analyst | 5:00 |
| 08 | [History: fixed, vulnerable, rejected](guide-08-history.png) | analyst | 6:00 |
| 09 | [Suppress dialog](guide-09-suppress-dialog.png) | analyst | 6:30 |
| 10 | [A suppressed finding](guide-10-suppressed.png) | analyst | 6:30 |
| 11 | [Reports exported](guide-11-export.png) | analyst | 8:00 |
| 12 | [Rule change review](guide-12-rules-review.png) | admin | 9:00 |
| 13 | [Rescan under rule version 2](guide-13-rescan.png) | admin | 10:30 |
| 14 | [Audit log: config.change](guide-14-audit-config.png) | admin | 11:30 |
| 15 | [Scan history](guide-15-viewer-history.png) | viewer | 12:30 |
| 16 | [Scan page, read-only](guide-16-viewer-scan.png) | viewer | 12:30 |
| 17 | [Upload needs an analyst account](guide-17-viewer-upload.png) | viewer | 12:30 |
| 18 | [Server refuses the admin API: FORBIDDEN](guide-18-viewer-api-denied.png) | viewer | 12:30 |
| 19 | [Audit log: the viewer's access.denied](guide-19-audit-denied.png) | admin | 12:30 |

## Account management (`guide-20` to `guide-24`)

Captured while checking the Admin → Users section in headless Edge: every change confirmed in a dialog,
its effect checked with a separate client for the account, and the audit trail read back.
Described in the [admin guide](../admin-guide.md#manage-accounts).

| # | Screen |
|---|---|
| 20 | [Users: your own row offers only Reset password…](guide-20-users.png) |
| 21 | [Create user: confirm the account and role](guide-21-create-confirm.png) |
| 22 | [Disable dialog](guide-22-disable-dialog.png) |
| 23 | [Reset password dialog](guide-23-reset-password.png) |
| 24 | [Audit log: user.create, disable, enable, role_change, password_reset](guide-24-audit-user-changes.png) |
