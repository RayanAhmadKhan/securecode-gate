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
