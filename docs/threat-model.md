
# SecureCode Gate — Threat Model

Owner: Ghulam Dastgir (QA). Last updated: 2026-11-27 (v1.1). Update this file whenever a
mitigation lands or a new threat is found; every row must point at code and at a test.

## 1. Scope

The SecureCode Gate portal: browser UI, FastAPI server, ZIP upload and extraction, the static
analysis engine, the SQLite database and the temporary extraction directory. The data flows and
trust boundaries are drawn in [dfd.md](dfd.md).

Out of scope: the host OS, TLS termination and reverse proxy (we run locally on `localhost`),
and the security of the code being scanned. We report on uploaded code, we don't fix it.

## 2. Assets

| Asset | Why it matters |
|---|---|
| User accounts and sessions | Control who can upload, suppress, export and administer |
| Uploaded source code | May contain customers' secrets; we must not keep it or leak it |
| Findings and redacted snippets | Describe exploitable weaknesses in someone's code |
| Rule configuration | Weakening it silently hides vulnerabilities |
| Audit log | Evidence of who did what; must be trustworthy |
| The server itself | Must not execute uploaded code or be crashed by uploads |

## 3. Actors

- **Anonymous attacker** on the network: no account.
- **Malicious or careless analyst**: uploads crafted ZIPs, tries admin actions.
- **Viewer** trying to go beyond read-only.
- **Malicious uploaded code**: the content of a ZIP is attacker-controlled data.

## 4. STRIDE threats and mitigations

Status: **Implemented** = code merged and test passing. **Partial** = some layers done. **Planned** =
designed and assigned to an owner, tests may already exist as `xfail`.

| ID | STRIDE | Threat | Mitigation | Implemented in | Proven by | Status |
|---|---|---|---|---|---|---|
| TM-01 | Tampering, Elevation | **Zip slip**: an entry named `../../evil.py`, `/tmp/x` or `C:/x` writes outside the extraction directory | Reject absolute paths, `..` segments and drive letters before extracting (`ZIP_PATH_TRAVERSAL`); extract only into a server-generated uuid directory; resolve each target path and check it stays inside; also rejects `\`-style `..`, `:` and control characters | `backend/app/upload/safe_zip.py` | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code` (path_traversal, absolute_path, drive_letter); `tests/test_safe_zip.py::test_unsafe_names_are_rejected`; `tests/test_safe_zip.py::test_nothing_written_outside_destination` | Implemented |
| TM-02 | Denial of service | **Zip bomb**: tiny ZIP expanding to gigabytes | Per-entry compression ratio ≤ 100:1 (`ZIP_BOMB_SUSPECTED`); total uncompressed ≤ 50 MB; count real bytes while extracting (declared sizes can lie) | `backend/app/upload/safe_zip.py`; limits in `backend/app/config.py` | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code` (zip_bomb, uncompressed_too_large); `tests/test_safe_zip.py::test_compression_ratio_limit`; `tests/test_upload_security.py::test_zip_bomb_exceeds_ratio_but_not_total_size`; `tests/test_upload_security.py::test_limits_match_server_defaults` | Implemented |
| TM-03 | Denial of service | **Huge upload / huge or many files** exhaust memory, disk or CPU | Request body read only after auth; `Content-Length` checked first and chunked bodies cut off at 10 MB + 64 KB while streaming; max 2,000 entries; rate limits 10 uploads and 30 report exports per minute per user; engine skips files it can't parse instead of crashing; files over 1 MB skipped; 10 s budget per file and 120 s per scan, enforced cooperatively | `backend/app/upload/receive.py`, `backend/app/api/scans.py`, `backend/app/api/reports.py`, `backend/app/engine/runner.py`, `backend/app/engine/budget.py` | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code` (oversized, too_many_files); `tests/test_scans_api.py::test_chunked_upload_over_limit_is_cut_off_while_streaming`; `tests/test_scans_api.py::test_auth_runs_before_the_body_is_read`; `tests/test_scans_api.py::test_upload_rate_limit_per_user`; `tests/test_api_security_review.py::test_report_export_is_rate_limited_per_user_and_audited`; `tests/test_engine_core.py::test_bad_files_are_skipped_with_reason_and_scan_continues`; `tests/test_engine_robustness.py::test_files_over_the_size_cap_are_skipped_and_the_scan_continues`; `tests/test_engine_robustness.py::test_a_file_that_runs_out_of_time_is_skipped_without_partial_findings`; `tests/test_engine_robustness.py::test_the_whole_scan_has_a_budget_and_keeps_earlier_findings` | Implemented |
| TM-04 | Tampering, Info disclosure | **Symlink entry** pointing at `/etc/passwd` or outside the upload | Reject symlink entries (`ZIP_SYMLINK`); the engine never follows symlinks even if one appears on disk | `backend/app/upload/safe_zip.py`; `backend/app/engine/runner.py` | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code` (symlink); `tests/test_safe_zip.py::test_symlink_entry`; `tests/test_engine_core.py::test_symlinks_are_not_followed` (runs on Linux CI) | Implemented |
| TM-05 | Spoofing | **Authentication bypass**: calling the API without a valid session, forged cookie | Every API route depends on `get_session` / `require_role`; unknown or expired tokens → 401 `AUTH_REQUIRED`; token looked up by sha256 | `backend/app/auth/dependencies.py`, `backend/app/auth/sessions.py`, all routers in `backend/app/api/` | `tests/test_smoke.py::test_stub_routes_require_login`; `tests/test_auth_api.py::test_forged_cookie_rejected`; `tests/test_upload_security.py::test_upload_without_login_is_rejected` | Implemented |
| TM-06 | Elevation of privilege | **Wrong role / IDOR**: viewer uploads, analyst un-suppresses or reads the audit log, guessing other users' scan ids | Server-side `require_role(...)` on every route; `/admin` protected at router level; generic 403 `FORBIDDEN` that never says whether the record exists, audited as `access.denied`; uuid4 ids. All roles may read all scans by contract, so record-level checks apply to write/export actions | `backend/app/auth/dependencies.py`, `backend/app/api/*.py` | `tests/test_auth_api.py::test_role_matrix`; `tests/test_auth_api.py::test_viewer_cannot_use_analyst_route`; `tests/test_upload_security.py::test_viewer_cannot_upload_even_a_valid_zip`; `tests/test_api_security_review.py::test_every_api_route_is_reviewed`; `tests/test_api_security_review.py::test_route_has_the_contract_guard`; `tests/test_tfinal.py::test_reading_another_users_scan_is_allowed_but_unknown_ids_are_generic_404`; `tests/test_tfinal.py::test_wrong_role_gets_generic_403_audited_and_nothing_changes` | Implemented |
| TM-07 | Tampering | **CSRF**: another site makes the browser POST to our API | `SameSite=Strict` cookie; per-session random CSRF token required in `X-CSRF-Token` on every POST/PUT/PATCH/DELETE, checked in `get_session` (so no route can forget it), constant-time compare; UI keeps the token in memory only | `backend/app/auth/dependencies.py`, `backend/app/auth/sessions.py`, `frontend/js/api.js` | `tests/test_auth_api.py::test_logout_without_csrf_rejected`; `tests/test_auth_api.py::test_wrong_csrf_rejected`; `tests/test_auth_api.py::test_csrf_checked_on_protected_post_routes`; `tests/test_auth_units.py::test_csrf_matches` | Implemented |
| TM-08 | Spoofing | **Brute force / credential stuffing** on login | Rate limit 5/min per IP+username (429 + `Retry-After`); lockout for 15 min after 5 wrong passwords; identical response for unknown user and wrong password; dummy bcrypt check for unknown users (no timing oracle); bcrypt cost 12 | `backend/app/api/auth.py`, `backend/app/auth/rate_limit.py`, `backend/app/auth/passwords.py` | `tests/test_auth_api.py::test_lockout_after_five_failures`; `tests/test_auth_api.py::test_login_rate_limited_per_ip_and_username`; `tests/test_auth_api.py::test_wrong_password_and_unknown_user_look_identical` | Implemented |
| TM-09 | Tampering, Info disclosure | **SQL injection in our own app** | Parameterized `?` queries only; filters bound as parameters with fixed SQL text; our own scanner (PY002) runs on `backend/` as a self-check | `backend/app/db/*_repo.py` | `tests/test_repositories.py::test_sql_injection_in_username_is_just_data`; `tests/test_self_scan.py::test_own_code_has_no_high_or_critical_findings`; `tests/test_sql_literals.py::test_backend_sql_is_never_built_at_runtime` | Implemented |
| TM-10 | Tampering | **XSS in the findings view**: snippets, file names and messages come from attacker-controlled code | UI builds DOM with `createElement`/`textContent` only, never `innerHTML`; `javascript:` URLs rejected; CSP `default-src 'self'` blocks inline/injected scripts; `nosniff`; reports downloaded as attachments, never rendered | `frontend/js/dom.js`, `backend/app/main.py` (headers), `backend/app/api/reports.py` | `tests/test_frontend.py::test_js_never_turns_data_into_html`; `tests/test_frontend.py::test_markup_is_csp_compatible`; `tests/test_smoke.py::test_security_headers_on_every_response`; `tests/test_reports.py::test_export_is_a_download_and_audited` | Implemented |
| TM-11 | Information disclosure | **Secret leakage** through snippets, audit details, logs or error messages | Engine redacts secrets in snippets *before* truncating, and reports redact again; uploaded source is deleted after the scan, and at startup when a crash skipped that; audit details redact password/token/secret/session keys; global handler returns `INTERNAL_ERROR` with no stack trace; validation errors name fields but never echo values or client-chosen keys | `backend/app/engine/snippets.py`, `backend/app/reports/common.py`, `backend/app/db/recovery.py`, `backend/app/db/audit_repo.py`, `backend/app/main.py` | `tests/test_engine_core.py::test_redact_secrets`; `tests/test_engine_core.py::test_snippet_is_redacted_and_capped`; `tests/test_reports.py::test_reports_never_contain_the_hardcoded_secret`; `tests/test_recovery.py::test_server_start_removes_code_left_by_a_crash`; `tests/test_repositories.py::test_audit_redacts_sensitive_keys_at_any_depth`; `tests/test_api_security_review.py::test_no_response_or_audit_entry_leaks_credentials`; `tests/test_smoke.py::test_unhandled_exception_returns_generic_error_without_details`; `tests/test_auth_api.py::test_login_validation_does_not_echo_password` | Implemented |
| TM-12 | Repudiation, Tampering | **Audit log tampering**: deleting or editing evidence | SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers abort; the audit repository has no update/delete functions; events committed immediately; action names validated | `backend/app/db/schema.sql`, `backend/app/db/audit_repo.py` | `tests/test_db_schema.py::test_audit_events_cannot_be_updated`; `tests/test_db_schema.py::test_audit_events_cannot_be_deleted`; `tests/test_repositories.py::test_audit_repo_exposes_no_update_or_delete` | Implemented |
| TM-13 | Spoofing | **Session hijack or fixation** | Cookie `HttpOnly` + `SameSite=Strict` + `Secure` off localhost; 32-byte random token, only its sha256 stored; new session on every login; 30 min idle / 8 h absolute expiry; logout deletes the server-side session | `backend/app/auth/sessions.py`, `backend/app/api/auth.py` | `tests/test_auth_api.py::test_login_success`; `tests/test_auth_api.py::test_relogin_rotates_session`; `tests/test_auth_api.py::test_idle_expired_session_rejected`; `tests/test_auth_api.py::test_absolute_expired_session_rejected`; `tests/test_auth_units.py::test_session_stores_only_token_hash` | Implemented |
| TM-14 | Elevation of privilege | **Uploaded code executes on our server** during analysis | The engine only parses (`ast.parse`, tree-sitter); it never imports, compiles to bytecode or runs files; no `eval`, `shell=True` or `pickle` in our code | `backend/app/engine/parsers.py`, `backend/app/engine/runner.py` | `tests/test_engine_core.py::test_scanning_does_not_execute_code` | Implemented |
| TM-15 | Info disclosure, Tampering | **Clickjacking, MIME sniffing, cached API responses** | `X-Frame-Options: DENY` + `frame-ancestors 'none'`; `X-Content-Type-Options: nosniff`; `Cache-Control: no-store` on `/api/*`; `Referrer-Policy: no-referrer` | `backend/app/main.py` | `tests/test_smoke.py::test_security_headers_on_every_response`; `tests/test_smoke.py::test_api_responses_are_not_cached` | Implemented |
| TM-16 | Tampering, Repudiation | **Rule config tampering** to silently hide findings | Admin-only API; every change is a new version row (UPDATE blocked by trigger) with a change note and a `config.change` audit event; each scan records its `rule_config_version` | `backend/app/db/schema.sql`; `backend/app/api/admin.py`; `backend/app/engine/rule_config.py` | `tests/test_db_schema.py::test_rule_config_versions_are_immutable`; `tests/test_admin_api.py::test_put_creates_a_new_version_with_diff`; `tests/test_admin_api.py::test_non_admins_are_denied_and_audited`; `tests/test_admin_api.py::test_config_change_applies_to_the_next_scan` | Implemented |
| TM-17 | Tampering | **Scan evasion**: a file padded until it can't be parsed (e.g. a 3,000-term concatenation) is skipped, hiding its findings | Skipped files are recorded with a reason, not silently dropped; the scans API returns them as `skipped_files` and the scan page lists them under "Files not analysed" with a plain-language reason (screenshot `docs/screenshots/11-scan-skipped-files.png`); timed-out files keep no partial findings | `backend/app/engine/runner.py` (`ScanResult.skipped`); `backend/app/api/scans.py`; `frontend/js/scan-view.js` | `tests/test_engine_core.py::test_bad_files_are_skipped_with_reason_and_scan_continues`; `tests/test_scans_api.py::test_upload_scans_and_stores_findings`; `tests/test_frontend_js.py::test_js_behaviour[scan-view.test.mjs]`; `tests/test_engine_robustness.py::test_a_file_that_runs_out_of_time_is_skipped_without_partial_findings` | Implemented |
| TM-18 | Repudiation, Tampering | **Suppression abuse**: hiding a real finding without a trace, or rewriting/deleting the reason later | Suppress needs analyst/admin, CSRF, `confirm: true` and a 10–500 character reason; un-suppress is admin only; both audited with who/why; suppression rows are never deleted and only the revoke columns can change once (DB triggers); one active suppression per fingerprint (partial unique index) | `backend/app/api/findings.py`, `backend/app/db/suppressions_repo.py`, `backend/app/db/schema.sql` | `tests/test_suppression_api.py::test_viewer_cannot_suppress_and_is_audited`; `tests/test_suppression_api.py::test_analyst_cannot_unsuppress`; `tests/test_suppression_api.py::test_suppressions_cannot_be_deleted_or_rewritten`; `tests/test_suppression_api.py::test_admin_unsuppress_revokes_and_keeps_history` | Implemented |
| TM-19 | Elevation of privilege, Repudiation, Denial of service | **Account management abuse**: a one-click admin account created by mistake or by a hijacked session; account changes (disable, role, password) made without a trace; an admin locking every other admin out; a disabled user's open session still working | Creating an account and every change need `confirm: true` (and a ticked confirmation in the UI) plus CSRF; all are audited as `user.*` without the password; disabling and password resets end the account's sessions at once; an admin can't disable or demote themselves and the last enabled admin can't be removed; unknown ids get the generic 404 | `backend/app/api/admin.py`, `backend/app/db/users_repo.py`, `frontend/js/admin.js` | `tests/test_user_admin.py::test_creating_a_user_needs_confirmation`; `tests/test_user_admin.py::test_disable_signs_the_user_out_and_blocks_sign_in`; `tests/test_user_admin.py::test_every_change_needs_confirmation_and_csrf`; `tests/test_user_admin.py::test_admins_cannot_disable_or_demote_themselves`; `tests/test_user_admin.py::test_the_last_enabled_admin_cannot_be_removed`; `tests/test_user_admin.py::test_password_reset_ends_sessions_and_swaps_the_password`; `tests/test_user_admin.py::test_non_admins_are_refused_and_audited` | Implemented |

## 5. Residual risks and assumptions

- **`SCG_COOKIE_SECURE=auto` trusts the Host header.** It only affects the requester's own cookie, so it
  can't be used against another user. Any non-local deployment must set
  `SCG_COOKIE_SECURE=true` explicitly (raised in the PR #1 review).
- **Rate limits are per process and in memory.** They reset on restart and are not shared between
  workers. Fine for one local process; a multi-worker deployment would need a shared store.
- **Login rate limit is keyed on IP+username.** Password spraying (one attempt per many usernames from
  one IP) is limited only by the per-account lockout.
- **Regex-based redaction can miss unusual secret formats.** Snippets are capped at 200 characters
  and uploaded code is never stored, which limits the damage.
- **The SQLite file is trusted.** Anyone with file-system access can drop the triggers. Protect the
  `data/` directory with OS permissions and keep backups.
- **No full taint tracking in the engine.** Known false negatives and false positives are listed per
  rule in [rules.md](rules.md) (every example there is checked by `tests/test_rules_doc.py`) and the
  general limits in [limitations-and-ethics.md](limitations-and-ethics.md).
- **One server process per database.** Startup recovery assumes no other process is scanning; running
  uvicorn with `--workers` would let a restarted worker fail another worker's scans
  ([setup guide §6](setup-guide.md#6-run-the-server)).
- **The emergency account commands are not audited.** Account changes are made, confirmed and
  audited in the portal (TM-19). The database commands remain only for when no admin can sign in
  ([admin guide](admin-guide.md#incident-commands)), and they leave no audit entry.
- **A disabled account's sign-in message doesn't say it was disabled.** It says "This account is
  locked. Try again later, or ask an administrator.", which is true for both a lockout and a disable
  and reveals neither.

## 6. How to keep this honest

`tests/test_docs.py` checks that every `tests/...py::test_name` referenced in this file and in
[test-plan.md](test-plan.md) exists, so a renamed or deleted test breaks CI instead of leaving a
stale claim here.
