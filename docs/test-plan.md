# SecureCode Gate — Test Plan

Owner: Ghulam Dastgir (QA). "Actual" and "Pass/Fail" are updated whenever a test lands or the suite is
re-run; the final run goes into `docs/test-results.md` .

**Last run:** 2026-11-24, `pytest -q --cov=backend` → 561 passed, 1 skipped (the symlink test needs Linux; it
runs on CI). Line + branch coverage of `backend/`: **93.9%** (CI fails below 70%).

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
| T3.3 | Engine output for every fixture vs stored snapshot | Exactly equal to `fixtures/expected/*.json` | Not run: snapshots pending | `tests/test_t3_regression.py` (planned) | Pending |

## T4 — Size limits

| ID | Input | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| T4.1 | `oversized.zip` (10.5 MB) | 413 `UPLOAD_TOO_LARGE`, scan `rejected` | As expected | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[oversized]` | Pass |
| T4.2 | `uncompressed_too_large.zip` (60 MB uncompressed, each entry ~40:1) | 413 `UPLOAD_TOO_LARGE` | As expected | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[uncompressed_too_large]` | Pass |
| T4.3 | `too_many_files.zip` (2,500 entries) | 400 `ZIP_TOO_MANY_FILES` | As expected | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code[too_many_files]` | Pass |
| T4.4 | ZIP of exactly 10 MB (10,485,760 bytes), and 10 MB + 1 byte | First accepted (201), second 413 `UPLOAD_TOO_LARGE` with a `rejected` scan row | As expected | `tests/test_t4_size_limits.py::test_zip_exactly_at_size_limit_is_accepted`; `tests/test_t4_size_limits.py::test_zip_one_byte_over_size_limit_is_rejected` | Pass |
| T4.6 | Total uncompressed exactly at the limit, and limit + 1 byte (incompressible data, limit lowered to 8 KB for the test) | First accepted, second 413 `UPLOAD_TOO_LARGE` | As expected | `tests/test_t4_size_limits.py::test_total_uncompressed_size_boundary` | Pass |
| T4.7 | Exactly 2,000 entries, and 2,001 (also: 2,000 files + 1 folder entry) | First accepted with 2,000 files analysed, the others 400 `ZIP_TOO_MANY_FILES` | As expected | `tests/test_t4_size_limits.py::test_entry_count_boundary`; `tests/test_t4_size_limits.py::test_directory_entries_count_towards_the_entry_limit` | Pass |
| T4.5 | Generated fixtures really exceed the limits they test | Sizes/ratios/counts as designed, limits equal to server defaults | As designed | `tests/test_upload_security.py::test_limits_match_server_defaults` | Pass |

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
| TF.1 | Malformed / oversized / extra-field login bodies | 422 `VALIDATION_ERROR`, input not echoed | As expected | `tests/test_auth_api.py::test_login_validation_does_not_echo_password` | Pass |
| TF.2 | Unauthenticated and wrong-role requests to every route | 401 / generic 403, `access.denied` audited, nothing leaked | As expected | `tests/test_auth_api.py::test_role_matrix`; `tests/test_auth_api.py::test_viewer_cannot_use_analyst_route`; `tests/test_smoke.py::test_stub_routes_require_login` | Pass |
| TF.3 | Missing / wrong CSRF token | 403 `CSRF_FAILED`, audited | As expected | `tests/test_auth_api.py::test_logout_without_csrf_rejected`; `tests/test_auth_api.py::test_wrong_csrf_rejected` | Pass |
| TF.4 | Brute force: 5 wrong passwords, then rate limit | Lockout 423 only with correct password; 429 + `Retry-After` | As expected | `tests/test_auth_api.py::test_lockout_after_five_failures`; `tests/test_auth_api.py::test_login_rate_limited_per_ip_and_username` | Pass |
| TF.5 | Expired (idle / absolute) and forged sessions | 401 | As expected | `tests/test_auth_api.py::test_idle_expired_session_rejected`; `tests/test_auth_api.py::test_absolute_expired_session_rejected`; `tests/test_auth_api.py::test_forged_cookie_rejected` | Pass |
| TF.6 | Unhandled server exception | 500 `INTERNAL_ERROR`, no stack trace, headers present | As expected | `tests/test_smoke.py::test_unhandled_exception_returns_generic_error_without_details` | Pass |
| TF.7 | Audit log UPDATE / DELETE | Rejected by trigger | Rejected | `tests/test_db_schema.py::test_audit_events_cannot_be_updated`; `tests/test_db_schema.py::test_audit_events_cannot_be_deleted` | Pass |
| TF.8 | Same ZIP submitted twice; suppress in the first | Two scans, same fingerprints, suppression carried over with who/why | Second scan's matching finding is `suppressed` with the original reason and user; changed code is reported again | `tests/test_t1_seeded.py::test_rescanning_gives_identical_fingerprints`; `tests/test_suppression_api.py::test_rescan_of_same_code_stays_suppressed_with_who_and_why`; `tests/test_suppression_api.py::test_changed_code_is_not_suppressed` | Pass |
| TF.9 | Engine raises during a scan | Scan `failed`, `INTERNAL_ERROR`, no stack trace | Engine side: a failing rule is recorded and the scan continues | `tests/test_engine_core.py::test_crashing_rule_is_recorded_not_raised` | Partial |
| TF.10 | Server restart with a scan stuck in `queued` | DB persists; stuck scan marked `failed` / `INTERNAL_ERROR` and audited | As expected; completed scans untouched | `tests/test_admin_api.py::test_startup_marks_interrupted_scans_failed` | Pass |
| TF.11 | Our scanner on our own `backend/` and `frontend/` | Zero high/critical findings | Manual run 2026-11-22 on `backend/`: 0 findings | `tests/test_self_scan.py` (planned) | Partial |
| TF.12 | Admin changes a rule severity, then rescan | New `rule_config_version` and severity on the new scan; `config.change` audited | Scan 1 used v1 (PY005 medium), scan 2 used v2 (PY005 low); scan 1 still reports v1; audit diff recorded | `tests/test_admin_api.py::test_config_change_applies_to_the_next_scan`; `tests/test_admin_api.py::test_put_creates_a_new_version_with_diff` | Pass |
| TF.13 | Frontend renders attacker-controlled snippet text | Never parsed as HTML; CSP-compatible pages | No `innerHTML`/`eval`, no inline scripts/handlers/styles | `tests/test_frontend.py::test_js_never_turns_data_into_html`; `tests/test_frontend.py::test_markup_is_csp_compatible` | Pass |
