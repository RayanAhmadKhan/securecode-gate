# SecureCode Gate — Test Plan

Owner: Ghulam Dastgir (QA). "Actual" and "Pass/Fail" are updated whenever a test lands or the suite is
re-run; the final run goes into `docs/test-results.md` .

**Last run:** 2026-11-24, `pytest -q --cov=backend` → 763 passed, 1 skipped (the symlink test needs Linux; it
runs on CI). Line + branch coverage of `backend/`: **95.2%** (CI fails below 70%).

Pass/Fail values: **Pass**, **Fail**, **Partial** (some parts proven), **Pending** (not runnable yet).

## T1 — Seeded vulnerabilities are detected

| ID | Input | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| T1.1 | `fixtures/vulnerable/python/*.py` scanned directly by the engine | Every line marked `# expect: <RULE>` reported with that rule, nothing else | 36/36 marked lines detected (5×PY001, 6×PY002, 7×PY003, 6×PY004, 4×PY005, 3×PY006, 5×GEN001), 0 extra | `tests/test_engine_python.py::test_every_marked_line_is_detected_and_nothing_else` | Pass |
| T1.2 | Same, confidence and evidence | Confidence follows the contract (literal low / variable medium / built or untrusted high) and `evidence` records the reason | 16 checked cases match | `tests/test_engine_python.py::test_confidence_and_evidence` | Pass |
| T1.3 | Each `fixtures/vulnerable/<language>/` folder zipped and uploaded through `POST /api/scans` as analyst | Findings from `GET /api/scans/{id}/findings` match `fixtures/expected/*.json` (rule_id + file + line, plus severity and confidence) | Python: 36/36, JavaScript: 23/23, no extra, no skipped files | `tests/test_t1_seeded.py::test_seeded_project_findings_match_expected` | Pass |
| T1.3b | One ZIP with vulnerable **and** safe folders of both languages | Only the seeded findings, labelled with the right language | 59/59, safe files add nothing | `tests/test_t1_seeded.py::test_mixed_project_with_safe_code_reports_only_seeded_findings` | Pass |
| T1.3c | Same project uploaded twice | Two scans, identical fingerprints | Identical | `tests/test_t1_seeded.py::test_rescanning_gives_identical_fingerprints` | Pass |
| T1.4 | `fixtures/vulnerable/javascript/*.js` (JS001–JS004, GEN001) | Every line marked `// expect: <RULE>` reported with that rule, nothing else | 23/23 marked lines detected (5×JS001, 6×JS002, 4×JS003, 4×JS004, 4×GEN001), 0 extra | `tests/test_engine_javascript.py::test_every_marked_line_is_detected_and_nothing_else` | Pass |
| T1.5 | Every vulnerable fixture vs `fixtures/expected/<file>.json` | Same rule_id, line, severity and confidence | All 12 files match | `tests/test_engine_expected.py::test_findings_match_expected_json` | Pass |

## T2 — Precision on safe look-alike code

| ID | Input | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| T2.1 | `fixtures/safe/python/*.py` (literal_eval, parameterized SQL, list-arg subprocess, constant f-strings, safe YAML loaders, usedforsecurity=False, verify=True, env-loaded/placeholder secrets …) | Zero findings | 0 findings | `tests/test_engine_python.py::test_safe_fixtures_produce_zero_findings` | Pass |
| T2.1b | `fixtures/safe/javascript/*.js` (JSON.parse, function callbacks to timers, textContent, static innerHTML, execFile/spawn, RegExp.exec, parameterized queries, placeholder secrets …) | Zero findings | 0 findings | `tests/test_engine_javascript.py::test_safe_fixtures_produce_zero_findings` | Pass |
| T2.2 | Full fixture set through `scripts/run_eval.py`: vulnerable + safe (incl. tricky positives/negatives), then adding `fixtures/limitations/` | Precision ≥ 0.9 per rule and recall ≥ 0.9 on the core set; overall ≥ 0.9 on the full set; only documented misses; latency measured | Core: 74 TP, 0 FP, 0 FN (1.00 / 1.00 every rule). Full: 74 TP, 3 FP, 7 FN (precision 0.96, recall 0.91), all labelled limitations. Mean 2.0 ms, p95 3.8 ms per file. See `docs/evaluation.md` | `tests/test_t2_precision.py` | Pass |

## T3 — Regression

| ID | Input | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| T3.1 | Same directory scanned twice | Identical findings and fingerprints | Identical | `tests/test_engine_core.py::test_fingerprints_identical_across_rescans` | Pass |
| T3.2 | Code moved down/indented | Same fingerprint, new line number | Same fingerprint | `tests/test_engine_core.py::test_fingerprint_stable_when_code_moves` | Pass |
| T3.3 | One scan of `fixtures/` (vulnerable, safe, limitations; default config) vs committed snapshots | Every Finding field (column, end_line, redacted snippet, message, recommendation, cwe, evidence, fingerprint …) equals `fixtures/expected/snapshots/**/*.json`; vulnerable summaries equal `fixtures/expected/*.json`; no stale snapshots; no fixture skipped | All 30 fixtures match (16 with findings, 14 safe ones with none); changing one stored value fails exactly that fixture | `tests/test_t3_regression.py` | Pass |

To accept a deliberate engine change, regenerate the snapshots and review the diff before committing:
`python -m pytest tests/test_t3_regression.py --update-snapshots`, then `git diff fixtures/expected/`.
Regenerating cannot hide a missed vulnerability: T1.5 still checks the summaries against the `expect:`
markers in the fixture source.

## T4 — Size limits

| ID | Input | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| T4.1 | `oversized.zip` (10.5 MB) | 413 `UPLOAD_TOO_LARGE`, scan `rejected` | As expected | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[oversized]` | Pass |
| T4.2 | `uncompressed_too_large.zip` (60 MB uncompressed, each entry ~40:1) | 413 `UPLOAD_TOO_LARGE` | As expected | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[uncompressed_too_large]` | Pass |
| T4.3 | `too_many_files.zip` (2,500 entries) | 400 `ZIP_TOO_MANY_FILES` | As expected | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[too_many_files]` | Pass |
| T4.4 | ZIP of exactly 10 MB (10,485,760 bytes), and 10 MB + 1 byte | First accepted (201), second 413 `UPLOAD_TOO_LARGE` with a `rejected` scan row | As expected | `tests/test_t4_size_limits.py::test_zip_exactly_at_size_limit_is_accepted`; `tests/test_t4_size_limits.py::test_zip_one_byte_over_size_limit_is_rejected` | Pass |
| T4.5 | Generated fixtures really exceed the limits they test | Sizes/ratios/counts as designed, limits equal to server defaults | As designed | `tests/test_upload_security.py::test_limits_match_server_defaults` | Pass |
| T4.6 | Total uncompressed exactly at the limit, and limit + 1 byte (incompressible data, limit lowered to 8 KB for the test) | First accepted, second 413 `UPLOAD_TOO_LARGE` | As expected | `tests/test_t4_size_limits.py::test_total_uncompressed_size_boundary` | Pass |
| T4.7 | Exactly 2,000 entries, and 2,001 (also: 2,000 files + 1 folder entry) | First accepted with 2,000 files analysed, the others 400 `ZIP_TOO_MANY_FILES` | As expected | `tests/test_t4_size_limits.py::test_entry_count_boundary`; `tests/test_t4_size_limits.py::test_directory_entries_count_towards_the_entry_limit` | Pass |

## T5 — Malicious uploads

Each must return the stable code (no stack trace), store the scan as `rejected` with that
`error_code` (also visible through `GET /api/scans/{id}`, with no findings), write exactly
`scan.submit` then `scan.rejected` (whose details hold the code), and leave no files in the temp
directory. CI generates the ZIPs with `scripts/make_malicious_zips.py` before running pytest.

| ID | Input (generated by `scripts/make_malicious_zips.py`) | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| T5.1 | `zip_bomb.zip`: 20 MB of zeros, ~1000:1 | 400 `ZIP_BOMB_SUSPECTED` | As expected | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[zip_bomb]` | Pass |
| T5.2 | `path_traversal.zip`: `../../evil.py` | 400 `ZIP_PATH_TRAVERSAL` | As expected | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[path_traversal]` | Pass |
| T5.3 | `absolute_path.zip`: `/tmp/evil.py` | 400 `ZIP_PATH_TRAVERSAL` | As expected | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[absolute_path]` | Pass |
| T5.4 | `drive_letter.zip`: `C:/Windows/evil.py` | 400 `ZIP_PATH_TRAVERSAL` | As expected | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[drive_letter]` | Pass |
| T5.5 | `symlink.zip`: symlink entry → `/etc/passwd` | 400 `ZIP_SYMLINK` | As expected | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[symlink]` | Pass |
| T5.6 | `renamed_txt.zip`: text file renamed | 415 `UPLOAD_NOT_ZIP` | As expected | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[renamed_txt]` | Pass |
| T5.7 | `corrupt.zip`: PK header, truncated | 400 `ZIP_CORRUPT` | As expected | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[corrupt]` | Pass |
| T5.8 | `no_supported_files.zip`: only .md/.json/.txt | 400 `NO_SUPPORTED_FILES` | As expected | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[no_supported_files]` | Pass |
| T5.9 | `valid_control.zip` | 201, status `completed`, temp dir empty | As expected | `tests/test_t5_malicious.py::test_valid_control_upload_is_accepted` | Pass |
| T5.10 | Viewer uploads a valid ZIP | 403 `FORBIDDEN` | 403 `FORBIDDEN` | `tests/test_upload_security.py::test_viewer_cannot_upload_even_a_valid_zip` | Pass |
| T5.11 | Upload without logging in | 401 | 401 | `tests/test_upload_security.py::test_upload_without_login_is_rejected` | Pass |
| T5.12 | Three rejected uploads, then a valid one | Rejections leave nothing behind and don't block later uploads | Valid upload 201, temp dir empty | `tests/test_t5_malicious.py::test_rejections_do_not_block_later_valid_uploads` | Pass |

## T-final — Robustness and portal security

| ID | Input | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| TF.1 | Malformed JSON on every JSON endpoint (login, suppress, unsuppress, rules, users): truncated, not JSON, array/null/string, wrong types, unknown field, invalid UTF-8, 50,000-deep nesting; also wrong content type, empty body and broken multipart uploads | 400/422 `VALIDATION_ERROR`, nothing echoed, no stack trace, no state change, no scan row | As expected (45 malformed-body cases plus 5 others). Found and fixed: the validation message repeated the names of unknown fields, so a client could make the server echo text it chose; it now says "unexpected field" and only names fields our models define | `tests/test_tfinal.py::test_malformed_json_is_rejected_without_side_effects`; `tests/test_tfinal.py::test_wrong_content_type_and_empty_body_are_rejected`; `tests/test_tfinal.py::test_malformed_upload_request_is_not_a_scan`; `tests/test_auth_api.py::test_login_validation_does_not_echo_password` | Pass |
| TF.2 | Unauthenticated and wrong-role requests, each sent for an existing and an unknown scan/finding | 401 / generic 403 with the same body either way (existence not revealed); `access.denied` audited for logged-in users with only reason/method/path; no scan data in the response; nothing changed | As expected for 8 routes without login and 7 viewer/analyst denials | `tests/test_tfinal.py::test_unauthenticated_requests_get_the_same_generic_401`; `tests/test_tfinal.py::test_wrong_role_gets_generic_403_audited_and_nothing_changes`; `tests/test_tfinal.py::test_reading_another_users_scan_is_allowed_but_unknown_ids_are_generic_404`; `tests/test_auth_api.py::test_role_matrix` | Pass |
| TF.3 | Missing / wrong CSRF token | 403 `CSRF_FAILED`, audited | As expected | `tests/test_auth_api.py::test_logout_without_csrf_rejected`; `tests/test_auth_api.py::test_wrong_csrf_rejected` | Pass |
| TF.4 | Brute force: 5 wrong passwords, then rate limit | Lockout 423 only with correct password; 429 + `Retry-After` | As expected | `tests/test_auth_api.py::test_lockout_after_five_failures`; `tests/test_auth_api.py::test_login_rate_limited_per_ip_and_username` | Pass |
| TF.5 | Expired (idle / absolute) and forged sessions | 401 | As expected | `tests/test_auth_api.py::test_idle_expired_session_rejected`; `tests/test_auth_api.py::test_absolute_expired_session_rejected`; `tests/test_auth_api.py::test_forged_cookie_rejected` | Pass |
| TF.6 | Unhandled server exception | 500 `INTERNAL_ERROR`, no stack trace, headers present | As expected | `tests/test_smoke.py::test_unhandled_exception_returns_generic_error_without_details` | Pass |
| TF.7 | Audit log UPDATE / DELETE | Rejected by trigger | Rejected | `tests/test_db_schema.py::test_audit_events_cannot_be_updated`; `tests/test_db_schema.py::test_audit_events_cannot_be_deleted` | Pass |
| TF.8 | Same ZIP submitted twice; suppress in the first | Two scans, same fingerprints, suppression carried over with who/why | Second scan's matching finding is `suppressed` with the original reason and user; changed code is reported again | `tests/test_t1_seeded.py::test_rescanning_gives_identical_fingerprints`; `tests/test_suppression_api.py::test_rescan_of_same_code_stays_suppressed_with_who_and_why`; `tests/test_suppression_api.py::test_changed_code_is_not_suppressed`; `tests/test_tfinal.py::test_same_zip_twice_gives_two_scans_same_fingerprints_and_carries_suppression` | Pass |
| TF.9 | An exception in the engine, while storing findings, or while carrying suppressions over | 500 with the generic `INTERNAL_ERROR` body and security headers, no exception text; scan `failed`/`INTERNAL_ERROR` with no findings; report refused; `scan.submit` then `scan.failed` audited; temp dir empty; the next upload works | As expected at all three points. Found and fixed: findings used to be committed before suppressions were carried over, so a failure at that step left the `failed` scan with its findings; both now run in one transaction and are rolled back together. A crashing single rule is recorded and the scan continues | `tests/test_tfinal.py::test_scan_failure_is_safe_and_the_server_recovers`; `tests/test_scans_api.py::test_engine_failure_marks_scan_failed_without_leaking`; `tests/test_engine_core.py::test_crashing_rule_is_recorded_not_raised` | Pass |
| TF.10 | Server restarted twice after a scan, a suppression and a rule change, with a scan stuck in `queued` | Scans, findings, suppression, rule version and sessions persist; stuck scan `failed`/`INTERNAL_ERROR` with exactly one `scan.failed` across both restarts; earlier audit events unchanged and still append-only; a new scan uses the saved config and keeps the suppression | As expected | `tests/test_tfinal.py::test_restart_keeps_data_and_fails_stuck_scans_once`; `tests/test_tfinal.py::test_database_file_is_the_only_state`; `tests/test_admin_api.py::test_startup_marks_interrupted_scans_failed` | Pass |
| TF.11 | Our scanner on our own `backend/` and `frontend/`, strictest config (all rules, min confidence low) | Zero high/critical findings; every file parsed; any lower finding reviewed | 0 findings of any severity, no file skipped; the same call finds all 11 rules in the vulnerable fixtures | `tests/test_self_scan.py` | Pass |
| TF.12 | Admin changes JS002 high → medium → disabled; the same ZIP is scanned after each change (PY003 as an unchanged control) | Each scan records the version it used and that version's severity; earlier scans and their SARIF reports unchanged; `config.change` audited with diff and note; `scan.completed` records the version | v1: JS002 high (SARIF error, 8.0); v2: medium (warning, 5.5), same fingerprint; v3: JS002 gone; PY003 high throughout; the default v1 is audited as a system event | `tests/test_config_traceability.py`; `tests/test_admin_api.py::test_config_change_applies_to_the_next_scan`; `tests/test_admin_api.py::test_put_creates_a_new_version_with_diff` | Pass |
| TF.13 | Frontend renders attacker-controlled snippet text | Never parsed as HTML; CSP-compatible pages | No `innerHTML`/`eval`, no inline scripts/handlers/styles | `tests/test_frontend.py::test_js_never_turns_data_into_html`; `tests/test_frontend.py::test_markup_is_csp_compatible` | Pass |
| TF.14 | Oversized input: 3 MB login body, suppression reason of 501 vs 500 characters, change note of 501, a config with 1,000 unknown rules, too-long username/password, too-long query strings | 422 `VALIDATION_ERROR`, short response, nothing echoed or audited, no state change; exactly at the limit is accepted | As expected | `tests/test_tfinal.py::test_huge_login_body_is_rejected_and_not_echoed`; `tests/test_tfinal.py::test_suppression_reason_length_boundary`; `tests/test_tfinal.py::test_oversized_admin_input_is_rejected`; `tests/test_tfinal.py::test_oversized_query_strings_are_rejected` | Pass |
| TF.15 | Every `/api` route's real dependency tree compared with the role table in `docs/contracts.md`; 4 report exports in a minute with the limit at 3; viewer exports; every response and audit entry after a suppression and a user creation | Every route except login needs a session (so writes are CSRF-checked) and exactly the contract's roles; the 4th export is 429 `RATE_LIMITED` with `Retry-After`, audited as `ratelimit.hit`, per user; a viewer gets 403, never 429; no password, hash, session token or CSRF token of another user anywhere | As expected for all 14 routes. Found and fixed: report export had no rate limit (now 30/min per user) | `tests/test_api_security_review.py` | Pass |
| TF.16 | Hostile source files: over 1 MB, deep nesting, 100 KB member and `+` chains, UTF-16, Latin-1, NUL bytes, form feeds, U+2028, CR-only and CRLF line endings; a file that uses up its time; a scan that uses up its time | Never crashes or stalls: `too_large`, `timeout` (10 s per file) and `scan_timeout` (120 s per scan) are recorded as skipped, a timed-out file keeps no findings, earlier files keep theirs; snippets come from the line the parser reported | As expected (time tests use a fake clock). Found and fixed: a 100 KB file took 56 s, 2,000 small files about 9 minutes, and snippets were taken from the wrong line after form feeds, U+2028 or CR-only endings | `tests/test_engine_robustness.py` | Pass |
| TF.17 | Every screen at 1280 px and 375 px in a real browser (Edge): headings, accessible names, contrast, Tab order and focus rings, the suppress dialog, horizontal overflow | All controls named and reachable by Tab, focus rings ≥ 3:1, text ≥ 4.5:1, focus kept inside the open dialog, no page wider than the phone, every skip reason labelled | As expected; screenshots in `docs/screenshots/`. Found and fixed: focus rings were 2.1:1 and pages with tables were up to 885 px wide on a 375 px phone | `tests/test_frontend_css.py`; `tests/test_frontend_js.py::test_js_behaviour[scan-view.test.mjs]` | Pass |
