# SecureCode Gate — Test Results

Owner: Ghulam Dastgir. Results of the test plan ([test-plan.md](test-plan.md)) from a real run, plus the
integration walkthrough of the whole demo flow.

| | |
|---|---|
| Code tested | v1.1: `main` at `d00277e` (all PRs up to #29) with the v1.1 documentation branch |
| Local run | Windows 11, Python 3.12.10, Node 24.18.0 |
| CI | GitHub Actions, Ubuntu, Python 3.11: green on `main` and on every PR |
| Date | 2026-11-27 |

## Summary

- **Every test-plan row passes: 53 of 53 (100 %, target ≥ 80 %).** Each row is checked against the
  pytest results of the tests it cites; the table at the end is generated from that run.
  - TF.18–TF.20 were added for crash cleanup, the checked rules page and the demo.
  - TF.21 covers the admin account management added in v1.1.
- **Full suite:** 1044 passed, 2 skipped, 0 failed; 97.1 % line and 90.4 % branch coverage of
  `backend/` (CI fails below 70 %). The 2 skipped tests create symlinks, which Windows does not allow
  without admin rights; they run and pass on CI (Linux).
- **Release checks:** v1.0 and v1.1 each passed in a fresh clone set up by following the setup guide:
  every test, the evaluation reproduced, and the whole demo in a browser. v1.1 also checked the new
  account management in a browser ([release-check.md](release-check.md)).
- **Engine evaluation** ([evaluation.md](evaluation.md), from `scripts/run_eval.py`): core set 74 TP,
  0 FP, 0 FN (precision and recall 1.00 for every rule); full set including the documented limitations,
  precision 0.96 and recall 0.91; about 2 ms mean per file.
- **No open issues.** The two raised during integration, #18 and #20, were fixed and closed by #21 and
  #22.

## Integration walkthrough

The full demo flow was run by hand against a live server with a fresh database, as admin, analyst and
viewer. Screenshots of every screen are in [screenshots/](screenshots/README.md).

| Step | Result | Evidence |
|---|---|---|
| Sign in as each role; wrong password | All three sign in; wrong password gives a generic message | [01-login](screenshots/01-login.png), [02-login-error](screenshots/02-login-error.png), TF.4, TF.5 |
| Upload a safe sample | Completed, 0 findings | [10-scan-no-findings](screenshots/10-scan-no-findings.png), T2.1 |
| Upload the vulnerable sample | Completed: 74 findings (13 critical, 52 high, 9 medium) across 14 files | [07-scan-findings](screenshots/07-scan-findings.png), T1.3 |
| Upload all 12 malicious ZIPs | Each rejected with its stable code, a `rejected` scan row and `scan.rejected` in the audit log; nothing left in the temp folder | [05-upload-rejected](screenshots/05-upload-rejected.png), T4, T5 |
| Viewer tries to upload | 403 `FORBIDDEN`, audited | [17-upload-viewer](screenshots/17-upload-viewer.png), T5.10 |
| Scan history and filters (status, file name, bad status) | Correct rows; invalid filter is a 422 that names only the field | [12-dashboard](screenshots/12-dashboard.png) |
| Findings and filters (severity, rule, status, bad value, unknown scan) | Correct rows; 422 / generic 404 | [08-scan-filter-empty](screenshots/08-scan-filter-empty.png), TF.2 |
| Suppress a finding | Viewer 403; short reason and missing confirm 422; success 200; second suppress 422; analyst un-suppress 403 | [09-suppress-dialog](screenshots/09-suppress-dialog.png), TF.8 |
| Export JSON and SARIF | Downloads with `Content-Disposition: attachment`; unknown format 422; viewer 403; rejected scan has no report | T-final, `tests/test_reports.py` |
| Admin changes GEN001 high → low, then rescan | Version 2 saved and audited; rescan records version 2, GEN001 now low, the earlier suppression carried over | [19-admin-rules](screenshots/19-admin-rules.png), TF.12 |
| Admin creates a user; duplicate and weak password | 201; 422; 422 | `tests/test_admin_api.py` |
| Audit log | All expected actions present, no secrets in `details` | TF.7 |
| Sign out | 204, then 401 on the next request | TF.5 |

### Problems found and where they are fixed

All fixed and merged; each is covered by a test-plan row.

| Problem | Area | Fixed in | Row |
|---|---|---|---|
| Report export had no rate limit (login and upload did) | Rayan (API) | #19 | TF.15 |
| A 100 KB JavaScript member chain took 56 s to scan; a 5 MB file ran out of memory | Ikhlas (engine) | #21 (1 MB cap, 10 s per-file budget; about 2 s now) | TF.16 |
| No limit on a whole scan: 2,000 files that each stay under the per-file budget took about 9 minutes (found in review of #21) | Ikhlas (engine) | #21 (120 s per scan, remaining files `scan_timeout`) | TF.16 |
| Snippets taken from the wrong line after a form feed, U+2028 or CR-only line endings | Ikhlas (engine) | #21 | TF.16 |
| Rule config errors showed Pydantic type names and echoed submitted rule ids (#18) | Ikhlas (engine) | #21 | TF.16 |
| tree-sitter 0.26.1 crashes the whole process when its cancellable parse is used on sources over 64 KB | third-party | #21 avoids it (documented in `engine/budget.py`) | — |
| Focus rings were 2.1:1 against the page (WCAG needs 3:1) | Dawood (frontend) | #22 | TF.17 |
| Pages with tables were 657–885 px wide on a 375 px phone | Dawood (frontend) | #22 | TF.17 |
| No labels for the new `too_large`, `timeout` and `scan_timeout` skip reasons (#20) | Dawood (frontend) | #22 | TF.17 |
| Nothing checked that the tests the plan cites still exist; T4.5 was listed out of order | Ghulam (tests/docs) | #23 | all rows (`tests/test_test_results.py`) |
| Uploaded source code stayed on disk after a server crash (found verifying the setup guide) | Rayan (upload) | #24 | TF.18 |
| Demo ZIPs were not byte-identical across Python builds (found in review of #26) | Dawood (demo) | #26 | TF.20 |
| Creating an admin needed no confirmation; account changes were only possible through unaudited database commands (found checking the project against the brief) | Rayan (API), Dawood (UI) | #28, #29 | TF.21 |
| The locked-account message said "temporarily", untrue for a disabled account (found in review of #28 and #29) | Rayan (API), Dawood (UI) | #28, #29 | TF.21 |

## Results by test-plan row

Generated: do not edit this part by hand. To regenerate:

```
python -m pytest -q --junitxml=results.xml
python scripts/make_test_results.py results.xml
```

A row passes only if every test it cites ran and none failed; a cited test that no longer exists shows
as "No test found".

<!-- GENERATED: start (scripts/make_test_results.py) -->

### Summary

| | Result |
|---|---|
| Test-plan rows passing | **53 / 53 (100%)**, target ≥ 80% |
| Rows failing / no test found / skipped | 0 / 0 / 0 |
| pytest test cases | 1046: 1044 passed, 0 failed, 2 skipped |


### T1 — Seeded vulnerabilities are detected

| ID | What is tested | Result | Tests run | Linked tests |
|---|---|---|---|---|
| T1.1 | `fixtures/vulnerable/python/*.py` scanned directly by the engine | ✅ Pass | 1/1 passed | [`test_engine_python.py::test_every_marked_line_is_detected_and_nothing_else`](../tests/test_engine_python.py) |
| T1.2 | Same, confidence and evidence | ✅ Pass | 16/16 passed | [`test_engine_python.py::test_confidence_and_evidence`](../tests/test_engine_python.py) |
| T1.3 | Each `fixtures/vulnerable/<language>/` folder zipped and uploaded through `POST /api/scans` as analyst | ✅ Pass | 2/2 passed | [`test_t1_seeded.py::test_seeded_project_findings_match_expected`](../tests/test_t1_seeded.py) |
| T1.3b | One ZIP with vulnerable **and** safe folders of both languages | ✅ Pass | 1/1 passed | [`test_t1_seeded.py::test_mixed_project_with_safe_code_reports_only_seeded_findings`](../tests/test_t1_seeded.py) |
| T1.3c | Same project uploaded twice | ✅ Pass | 1/1 passed | [`test_t1_seeded.py::test_rescanning_gives_identical_fingerprints`](../tests/test_t1_seeded.py) |
| T1.4 | `fixtures/vulnerable/javascript/*.js` (JS001–JS004, GEN001) | ✅ Pass | 1/1 passed | [`test_engine_javascript.py::test_every_marked_line_is_detected_and_nothing_else`](../tests/test_engine_javascript.py) |
| T1.5 | Every vulnerable fixture vs `fixtures/expected/<file>.json` | ✅ Pass | 14/14 passed | [`test_engine_expected.py::test_findings_match_expected_json`](../tests/test_engine_expected.py) |

### T2 — Precision on safe look-alike code

| ID | What is tested | Result | Tests run | Linked tests |
|---|---|---|---|---|
| T2.1 | `fixtures/safe/python/*.py` (literal_eval, parameterized SQL, list-arg subprocess, constant f-strings, safe … | ✅ Pass | 1/1 passed | [`test_engine_python.py::test_safe_fixtures_produce_zero_findings`](../tests/test_engine_python.py) |
| T2.1b | `fixtures/safe/javascript/*.js` (JSON.parse, function callbacks to timers, textContent, static innerHTML, … | ✅ Pass | 1/1 passed | [`test_engine_javascript.py::test_safe_fixtures_produce_zero_findings`](../tests/test_engine_javascript.py) |
| T2.2 | Full fixture set through `scripts/run_eval.py`: vulnerable + safe (incl. tricky positives/negatives), then … | ✅ Pass | 20/20 passed | [`test_t2_precision.py`](../tests/test_t2_precision.py) |

### T3 — Regression

| ID | What is tested | Result | Tests run | Linked tests |
|---|---|---|---|---|
| T3.1 | Same directory scanned twice | ✅ Pass | 1/1 passed | [`test_engine_core.py::test_fingerprints_identical_across_rescans`](../tests/test_engine_core.py) |
| T3.2 | Code moved down/indented | ✅ Pass | 1/1 passed | [`test_engine_core.py::test_fingerprint_stable_when_code_moves`](../tests/test_engine_core.py) |
| T3.3 | One scan of `fixtures/` (vulnerable, safe, limitations; default config) vs committed snapshots | ✅ Pass | 61/61 passed | [`test_t3_regression.py`](../tests/test_t3_regression.py) |

### T4 — Size limits

| ID | What is tested | Result | Tests run | Linked tests |
|---|---|---|---|---|
| T4.1 | `oversized.zip` (10.5 MB) | ✅ Pass | 1/1 passed | [`test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[oversized]`](../tests/test_t5_malicious.py) |
| T4.2 | `uncompressed_too_large.zip` (60 MB uncompressed, each entry ~40:1) | ✅ Pass | 1/1 passed | [`test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[uncompressed_too_large]`](../tests/test_t5_malicious.py) |
| T4.3 | `too_many_files.zip` (2,500 entries) | ✅ Pass | 1/1 passed | [`test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[too_many_files]`](../tests/test_t5_malicious.py) |
| T4.4 | ZIP of exactly 10 MB (10,485,760 bytes), and 10 MB + 1 byte | ✅ Pass | 2/2 passed | [`test_t4_size_limits.py::test_zip_exactly_at_size_limit_is_accepted`](../tests/test_t4_size_limits.py)<br>[`test_t4_size_limits.py::test_zip_one_byte_over_size_limit_is_rejected`](../tests/test_t4_size_limits.py) |
| T4.5 | Generated fixtures really exceed the limits they test | ✅ Pass | 1/1 passed | [`test_upload_security.py::test_limits_match_server_defaults`](../tests/test_upload_security.py) |
| T4.6 | Total uncompressed exactly at the limit, and limit + 1 byte (incompressible data, limit lowered to 8 KB for … | ✅ Pass | 2/2 passed | [`test_t4_size_limits.py::test_total_uncompressed_size_boundary`](../tests/test_t4_size_limits.py) |
| T4.7 | Exactly 2,000 entries, and 2,001 (also: 2,000 files + 1 folder entry) | ✅ Pass | 3/3 passed | [`test_t4_size_limits.py::test_entry_count_boundary`](../tests/test_t4_size_limits.py)<br>[`test_t4_size_limits.py::test_directory_entries_count_towards_the_entry_limit`](../tests/test_t4_size_limits.py) |

### T5 — Malicious uploads

| ID | What is tested | Result | Tests run | Linked tests |
|---|---|---|---|---|
| T5.1 | `zip_bomb.zip`: 20 MB of zeros, ~1000:1 | ✅ Pass | 1/1 passed | [`test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[zip_bomb]`](../tests/test_t5_malicious.py) |
| T5.2 | `path_traversal.zip`: `../../evil.py` | ✅ Pass | 1/1 passed | [`test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[path_traversal]`](../tests/test_t5_malicious.py) |
| T5.3 | `absolute_path.zip`: `/tmp/evil.py` | ✅ Pass | 1/1 passed | [`test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[absolute_path]`](../tests/test_t5_malicious.py) |
| T5.4 | `drive_letter.zip`: `C:/Windows/evil.py` | ✅ Pass | 1/1 passed | [`test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[drive_letter]`](../tests/test_t5_malicious.py) |
| T5.5 | `symlink.zip`: symlink entry → `/etc/passwd` | ✅ Pass | 1/1 passed | [`test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[symlink]`](../tests/test_t5_malicious.py) |
| T5.6 | `renamed_txt.zip`: text file renamed | ✅ Pass | 1/1 passed | [`test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[renamed_txt]`](../tests/test_t5_malicious.py) |
| T5.7 | `corrupt.zip`: PK header, truncated | ✅ Pass | 1/1 passed | [`test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[corrupt]`](../tests/test_t5_malicious.py) |
| T5.8 | `no_supported_files.zip`: only .md/.json/.txt | ✅ Pass | 1/1 passed | [`test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[no_supported_files]`](../tests/test_t5_malicious.py) |
| T5.9 | `valid_control.zip` | ✅ Pass | 1/1 passed | [`test_t5_malicious.py::test_valid_control_upload_is_accepted`](../tests/test_t5_malicious.py) |
| T5.10 | Viewer uploads a valid ZIP | ✅ Pass | 1/1 passed | [`test_upload_security.py::test_viewer_cannot_upload_even_a_valid_zip`](../tests/test_upload_security.py) |
| T5.11 | Upload without logging in | ✅ Pass | 1/1 passed | [`test_upload_security.py::test_upload_without_login_is_rejected`](../tests/test_upload_security.py) |
| T5.12 | Three rejected uploads, then a valid one | ✅ Pass | 1/1 passed | [`test_t5_malicious.py::test_rejections_do_not_block_later_valid_uploads`](../tests/test_t5_malicious.py) |

### T-final — Robustness and portal security

| ID | What is tested | Result | Tests run | Linked tests |
|---|---|---|---|---|
| TF.1 | Malformed JSON on every JSON endpoint (login, suppress, unsuppress, rules, users): truncated, not JSON, … | ✅ Pass | 50/50 passed | [`test_tfinal.py::test_malformed_json_is_rejected_without_side_effects`](../tests/test_tfinal.py)<br>[`test_tfinal.py::test_wrong_content_type_and_empty_body_are_rejected`](../tests/test_tfinal.py)<br>[`test_tfinal.py::test_malformed_upload_request_is_not_a_scan`](../tests/test_tfinal.py)<br>[`test_auth_api.py::test_login_validation_does_not_echo_password`](../tests/test_auth_api.py) |
| TF.2 | Unauthenticated and wrong-role requests, each sent for an existing and an unknown scan/finding | ✅ Pass | 19/19 passed | [`test_tfinal.py::test_unauthenticated_requests_get_the_same_generic_401`](../tests/test_tfinal.py)<br>[`test_tfinal.py::test_wrong_role_gets_generic_403_audited_and_nothing_changes`](../tests/test_tfinal.py)<br>[`test_tfinal.py::test_reading_another_users_scan_is_allowed_but_unknown_ids_are_generic_404`](../tests/test_tfinal.py)<br>[`test_auth_api.py::test_role_matrix`](../tests/test_auth_api.py) |
| TF.3 | Missing / wrong CSRF token | ✅ Pass | 2/2 passed | [`test_auth_api.py::test_logout_without_csrf_rejected`](../tests/test_auth_api.py)<br>[`test_auth_api.py::test_wrong_csrf_rejected`](../tests/test_auth_api.py) |
| TF.4 | Brute force: 5 wrong passwords, then rate limit | ✅ Pass | 2/2 passed | [`test_auth_api.py::test_lockout_after_five_failures`](../tests/test_auth_api.py)<br>[`test_auth_api.py::test_login_rate_limited_per_ip_and_username`](../tests/test_auth_api.py) |
| TF.5 | Expired (idle / absolute) and forged sessions | ✅ Pass | 3/3 passed | [`test_auth_api.py::test_idle_expired_session_rejected`](../tests/test_auth_api.py)<br>[`test_auth_api.py::test_absolute_expired_session_rejected`](../tests/test_auth_api.py)<br>[`test_auth_api.py::test_forged_cookie_rejected`](../tests/test_auth_api.py) |
| TF.6 | Unhandled server exception | ✅ Pass | 1/1 passed | [`test_smoke.py::test_unhandled_exception_returns_generic_error_without_details`](../tests/test_smoke.py) |
| TF.7 | Audit log UPDATE / DELETE | ✅ Pass | 2/2 passed | [`test_db_schema.py::test_audit_events_cannot_be_updated`](../tests/test_db_schema.py)<br>[`test_db_schema.py::test_audit_events_cannot_be_deleted`](../tests/test_db_schema.py) |
| TF.8 | Same ZIP submitted twice; suppress in the first | ✅ Pass | 4/4 passed | [`test_t1_seeded.py::test_rescanning_gives_identical_fingerprints`](../tests/test_t1_seeded.py)<br>[`test_suppression_api.py::test_rescan_of_same_code_stays_suppressed_with_who_and_why`](../tests/test_suppression_api.py)<br>[`test_suppression_api.py::test_changed_code_is_not_suppressed`](../tests/test_suppression_api.py)<br>[`test_tfinal.py::test_same_zip_twice_gives_two_scans_same_fingerprints_and_carries_suppression`](../tests/test_tfinal.py) |
| TF.9 | An exception in the engine, while storing findings, or while carrying suppressions over | ✅ Pass | 5/5 passed | [`test_tfinal.py::test_scan_failure_is_safe_and_the_server_recovers`](../tests/test_tfinal.py)<br>[`test_scans_api.py::test_engine_failure_marks_scan_failed_without_leaking`](../tests/test_scans_api.py)<br>[`test_engine_core.py::test_crashing_rule_is_recorded_not_raised`](../tests/test_engine_core.py) |
| TF.10 | Server restarted twice after a scan, a suppression and a rule change, with a scan stuck in `queued` | ✅ Pass | 3/3 passed | [`test_tfinal.py::test_restart_keeps_data_and_fails_stuck_scans_once`](../tests/test_tfinal.py)<br>[`test_tfinal.py::test_database_file_is_the_only_state`](../tests/test_tfinal.py)<br>[`test_admin_api.py::test_startup_marks_interrupted_scans_failed`](../tests/test_admin_api.py) |
| TF.11 | Our scanner on our own `backend/` and `frontend/`, strictest config (all rules, min confidence low) | ✅ Pass | 6/6 passed | [`test_self_scan.py`](../tests/test_self_scan.py) |
| TF.12 | Admin changes JS002 high → medium → disabled; the same ZIP is scanned after each change (PY003 as an … | ✅ Pass | 5/5 passed | [`test_config_traceability.py`](../tests/test_config_traceability.py)<br>[`test_admin_api.py::test_config_change_applies_to_the_next_scan`](../tests/test_admin_api.py)<br>[`test_admin_api.py::test_put_creates_a_new_version_with_diff`](../tests/test_admin_api.py) |
| TF.13 | Frontend renders attacker-controlled snippet text | ✅ Pass | 18/18 passed | [`test_frontend.py::test_js_never_turns_data_into_html`](../tests/test_frontend.py)<br>[`test_frontend.py::test_markup_is_csp_compatible`](../tests/test_frontend.py) |
| TF.14 | Oversized input: 3 MB login body, suppression reason of 501 vs 500 characters, change note of 501, a config … | ✅ Pass | 11/11 passed | [`test_tfinal.py::test_huge_login_body_is_rejected_and_not_echoed`](../tests/test_tfinal.py)<br>[`test_tfinal.py::test_suppression_reason_length_boundary`](../tests/test_tfinal.py)<br>[`test_tfinal.py::test_oversized_admin_input_is_rejected`](../tests/test_tfinal.py)<br>[`test_tfinal.py::test_oversized_query_strings_are_rejected`](../tests/test_tfinal.py) |
| TF.15 | Every `/api` route's real dependency tree compared with the role table in `docs/contracts.md`; 4 report … | ✅ Pass | 24/24 passed | [`test_api_security_review.py`](../tests/test_api_security_review.py) |
| TF.16 | Hostile source files: over 1 MB, deep nesting, 100 KB member and `+` chains, UTF-16, Latin-1, NUL bytes, form … | ✅ Pass | 39/39 passed | [`test_engine_robustness.py`](../tests/test_engine_robustness.py) |
| TF.17 | Every screen at 1280 px and 375 px in a real browser (Edge): headings, accessible names, contrast, Tab order … | ✅ Pass | 23/23 passed | [`test_frontend_css.py`](../tests/test_frontend_css.py)<br>[`test_frontend_js.py::test_js_behaviour[scan-view.test.mjs]`](../tests/test_frontend_js.py) |
| TF.18 | Server killed mid-scan, then restarted | ✅ Pass | 4/5 passed, 1 skipped | [`test_recovery.py`](../tests/test_recovery.py)<br>[`test_admin_api.py::test_startup_marks_interrupted_scans_failed`](../tests/test_admin_api.py) |
| TF.19 | Every example in `docs/rules.md` (36 code blocks) scanned with the engine; the rule table, the known … | ✅ Pass | 42/42 passed | [`test_rules_doc.py`](../tests/test_rules_doc.py) |
| TF.20 | The demo in `docs/demo-script.md` through the API: safe ZIP, vulnerable ZIP, malicious ZIP, history, … | ✅ Pass | 5/5 passed | [`test_demo_flow.py`](../tests/test_demo_flow.py) |
| TF.21 | Admin account management: create without/with confirmation; disable, enable, role change and password reset … | ✅ Pass | 52/52 passed | [`test_user_admin.py`](../tests/test_user_admin.py)<br>[`test_api_security_review.py::test_route_has_the_contract_guard`](../tests/test_api_security_review.py)<br>[`test_frontend_js.py::test_js_behaviour[admin-view.test.mjs]`](../tests/test_frontend_js.py) |

<!-- GENERATED: end -->
