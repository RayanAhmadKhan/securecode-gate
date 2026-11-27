# SecureCode Gate — Final Report (v1.1)

Application Security course, Class 1 Group 2: Rayan Ahmad Khan, Ikhlas Ahmad, Dawood Shahzad and
Ghulam Dastgir. Owner: Ghulam Dastgir. Date: 2026-11-27.

Every claim below links to the evidence: a test (`tests/…::name`, run in CI on every change), a
screenshot, a log excerpt or a measured result. `tests/test_docs.py` fails CI if a test cited here
stops existing.

## Summary

SecureCode Gate is a web portal where an authorised user uploads a ZIP of a Python or JavaScript
project and gets back a list of insecure coding patterns, each with its line, severity, confidence,
evidence and fix. It works without running the uploaded code and without keeping it.

| Result | Value | Evidence |
|---|---|---|
| Test-plan rows passing (T1–T5, T-final) | **53 / 53** | [test-results.md](test-results.md) |
| Automated tests | **1044 passed, 2 skipped** on v1.1 (`d00277e`); the skips are symlink tests that run on Linux CI | [release check, v1.1](release-check.md#v11-release-check); [test-results.md](test-results.md) |
| Line / branch coverage of `backend/` | **97.1 % / 90.4 %** (95 % combined; CI gate 70 %) | [§8.3](#83-test-coverage) |
| Detection on the labelled fixtures | precision **1.00**, recall **1.00** (core); **0.96 / 0.91** with the documented limitations | [evaluation.md](evaluation.md) |
| Scan latency | **2.0 ms** mean, 3.8 ms p95 per file | [evaluation.md](evaluation.md#scan-latency-per-file) |
| Threats in the threat model | **19 / 19** implemented, each with a test | [threat-model.md](threat-model.md) |
| Release checks, v1.0 and v1.1 (fresh clone, setup guide, all tests, live demo) | **passed** | [release-check.md](release-check.md) |

## 1. The problem

Insecure patterns such as `eval()` on request data, SQL or shell commands built from strings,
`pickle` on untrusted input, disabled TLS checks, `innerHTML` with user data and hardcoded secrets
are easy to write and easy to miss in review. They are also easy to find mechanically, if you can
read the code safely.

That last part is the catch. A tool that accepts other people's code is itself a target:
- a crafted ZIP can write outside its folder (zip slip) or exhaust the disk (zip bomb);
- source code can carry secrets that must not leak;
- the findings themselves are a map of someone's weaknesses.

So the brief had two halves: a useful scanner, and a portal that is secure in its own right.

## 2. What was built

The pipeline, as specified in [contracts.md](contracts.md):

| Stage | What it does | Evidence |
|---|---|---|
| **FR-1 Upload** | Streams the ZIP after authentication, enforces size, entry count, compression ratio, paths and symlinks, and extracts into a server-generated folder that is always deleted | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code`, `tests/test_t5_malicious.py::test_valid_control_upload_is_accepted` |
| **FR-2 Rules** | 11 rules over Python `ast` and tree-sitter JavaScript trees; code is parsed, never run | [rules.md](rules.md); `tests/test_engine_core.py::test_scanning_does_not_execute_code` |
| **FR-3 Scoring** | Severity from the rule (admin-configurable) and confidence from how the argument was built, with the reason recorded | `tests/test_engine_python.py::test_confidence_and_evidence` |
| **FR-4 Findings** | Line, column, redacted snippet, message, recommendation, CWE, evidence and a fingerprint that survives code moving | `tests/test_engine_core.py::test_fingerprint_stable_when_code_moves` |
| **FR-5 Suppression** | Analysts suppress with a 10–500 character reason; it follows the code into later scans; only admins reopen; all audited | `tests/test_suppression_api.py::test_rescan_of_same_code_stays_suppressed_with_who_and_why` |
| **FR-6 Reports** | JSON and SARIF 2.1.0 downloads, secrets redacted again, suppressions with justification | `tests/test_reports.py::test_sarif_suppressions_only_on_suppressed_results`, `tests/test_reports.py::test_reports_never_contain_the_hardcoded_secret` |

Users work with it through the pages in the [user guide](user-guide.md) (screenshots of every
screen in [screenshots/](screenshots/README.md)), and the whole story can be shown in 14 minutes with
the [demo script](demo-script.md).

## 3. Architecture

A layered FastAPI application. Requests flow top-down through these layers, and every request passes
the security layer before reaching any feature.

```mermaid
flowchart TB
    subgraph L1["Presentation — frontend/ (HTML + vanilla JS, no innerHTML)"]
        pages["Sign in · History · Upload · Scan · Admin"]
    end
    subgraph L2["Security layer — backend/app/main.py, backend/app/auth/"]
        mw["Security headers · CSP · generic errors"]
        authn["Sessions · CSRF · require_role · rate limits · lockout"]
    end
    subgraph L3["API — backend/app/api/"]
        api["auth · scans · findings · reports · admin"]
    end
    subgraph L4["Domain"]
        upload["upload/ — streaming + safe ZIP extraction"]
        engine["engine/ — parsers, 11 rules, scoring, snippets, budgets"]
        reports["reports/ — JSON, SARIF 2.1.0"]
    end
    subgraph L5["Data — backend/app/db/"]
        repos["Repositories (parameterised SQL only)"]
        sqlite[("SQLite: users, sessions, scans, findings,<br/>suppressions, rule_configs, audit_events")]
        tmp[("tmp/uploads/scan-uuid — deleted after every scan")]
    end
    pages -->|JSON + session cookie + X-CSRF-Token| mw --> authn --> api
    api --> upload --> tmp
    api --> engine
    engine -->|reads, never runs| tmp
    api --> reports
    api --> repos --> sqlite
```

- **Trust boundaries.** Data flows and trust boundaries are drawn separately in [dfd.md](dfd.md).
- **The security layer can't be skipped.** Every API route needs a session (and so a CSRF check on
  writes) and exactly the roles in the contract, except login. A test reads the real dependency
  tree of every route, so a new or changed route fails until it is reviewed:
  `tests/test_api_security_review.py::test_route_has_the_contract_guard`,
  `tests/test_api_security_review.py::test_every_api_route_is_reviewed`.
- **The engine is pure.** `scan_directory(path, rule_config)` touches nothing but the files, so it
  is tested on its own: `tests/test_engine_core.py::test_scan_path_must_be_a_directory`.

## 4. Data model

Seven tables in one SQLite file ([schema.sql](../backend/app/db/schema.sql)):

```mermaid
erDiagram
    users ||--o{ sessions : "signs in with"
    users ||--o{ scans : uploads
    rule_configs ||--o{ scans : "used by"
    scans ||--o{ findings : contains
    findings ||--o{ suppressions : "suppressed by"
    users ||--o{ suppressions : "creates / revokes"
    users ||--o{ rule_configs : changes
    users ||--o{ audit_events : "acts in"
    users {
        text id PK "uuid4"
        text username UK
        text password_hash "bcrypt"
        text role
        int failed_logins
        text locked_until
    }
    sessions {
        text id PK "sha256(token)"
        text user_id FK
        text csrf_token
        text expires_at
    }
    scans {
        text id PK
        text owner_id FK
        text sha256 "of the ZIP"
        text status
        int rule_config_version FK
        text skipped_json
    }
    findings {
        text id PK
        text scan_id FK
        text rule_id
        text file_path
        int line
        text snippet "redacted"
        text severity
        text confidence
        text fingerprint
        text status
    }
    suppressions {
        text id PK
        text finding_id FK
        text fingerprint
        text reason "10-500 chars"
        text created_by FK
        text revoked_by FK
    }
    rule_configs {
        int version PK
        text config_json
        text changed_by FK
        text change_note
    }
    audit_events {
        int id PK
        text ts
        text actor_id
        text action
        text outcome
        text details_json
    }
```

The database itself enforces the rules that matter most, not just the code:

| Rule | Enforced by | Evidence |
|---|---|---|
| The audit log is append-only | `BEFORE UPDATE/DELETE` triggers | `tests/test_db_schema.py::test_audit_events_cannot_be_updated`, `tests/test_db_schema.py::test_audit_events_cannot_be_deleted`; [release check §2](release-check.md#2-the-demo) (`audit log is append-only`) |
| Rule configurations are versioned, never edited | `BEFORE UPDATE` trigger on `rule_configs` | `tests/test_db_schema.py::test_rule_config_versions_are_immutable` |
| Suppressions are never deleted, and only revoked once | Triggers; one active suppression per fingerprint | `tests/test_suppression_api.py::test_suppressions_cannot_be_deleted_or_rewritten` |
| Only the session token's hash is stored | `sessions.id` = sha256 of the token | `tests/test_auth_units.py::test_session_stores_only_token_hash` |
| Uploaded source code is never stored | Only findings (with redacted snippets, at most 200 characters) and the ZIP's SHA-256 are kept | `tests/test_engine_core.py::test_snippet_is_redacted_and_capped`; `tests/test_recovery.py::test_server_start_removes_code_left_by_a_crash` |

## 5. Security controls

| Area | Control | Evidence |
|---|---|---|
| Authentication | bcrypt (cost 12); identical answers for unknown user and wrong password; lockout after 5 failures for 15 min; 5 logins/min per IP+username | `tests/test_auth_api.py::test_wrong_password_and_unknown_user_look_identical`, `tests/test_auth_api.py::test_lockout_after_five_failures`, `tests/test_auth_api.py::test_login_rate_limited_per_ip_and_username` |
| Sessions | 32-byte random token in an HttpOnly, SameSite=Strict cookie; 30 min idle / 8 h absolute; rotated on login | `tests/test_auth_api.py::test_idle_expired_session_rejected`, `tests/test_auth_api.py::test_absolute_expired_session_rejected`, `tests/test_auth_api.py::test_relogin_rotates_session` |
| CSRF | Per-session token required on every POST/PUT/PATCH/DELETE, checked centrally | `tests/test_auth_api.py::test_csrf_checked_on_protected_post_routes` |
| Authorisation | Server-side `require_role` on every route, generic 403 that never reveals whether a record exists, audited | `tests/test_auth_api.py::test_role_matrix`, `tests/test_tfinal.py::test_wrong_role_gets_generic_403_audited_and_nothing_changes`; screenshot [viewer refused](screenshots/guide-18-viewer-api-denied.png) and [logged](screenshots/guide-19-audit-denied.png) |
| Account management | Creating an account and every change (disable, enable, role, password) need confirmation and are audited as `user.*`; disabling or a password reset ends the account's sessions at once; no self-disable or self-demotion; the last admin stays | `tests/test_user_admin.py::test_disable_signs_the_user_out_and_blocks_sign_in`, `tests/test_user_admin.py::test_every_change_needs_confirmation_and_csrf`, `tests/test_user_admin.py::test_the_last_enabled_admin_cannot_be_removed`; screenshots [confirm](screenshots/guide-21-create-confirm.png), [disable](screenshots/guide-22-disable-dialog.png), [audited](screenshots/guide-24-audit-user-changes.png) |
| Upload safety | Magic bytes, 10 MB / 50 MB / 2,000 entries / 100:1 ratio, no `..`, absolute paths, drive letters or symlinks; body read only after auth | `tests/test_t5_malicious.py::test_malicious_upload_rejected_with_stable_code`, `tests/test_t4_size_limits.py::test_zip_one_byte_over_size_limit_is_rejected`, `tests/test_scans_api.py::test_auth_runs_before_the_body_is_read` |
| Engine safety | Parse only; files over 1 MB skipped; 10 s per file and 120 s per scan; one bad file never stops the scan | `tests/test_engine_core.py::test_scanning_does_not_execute_code`, `tests/test_engine_robustness.py::test_the_whole_scan_has_a_budget_and_keeps_earlier_findings` |
| Rate limits | 10 uploads and 30 exports per minute per user | `tests/test_scans_api.py::test_upload_rate_limit_per_user`, `tests/test_api_security_review.py::test_report_export_is_rate_limited_per_user_and_audited` |
| Secrets and errors | Snippets redacted before storage and again in reports; no stack traces; validation never echoes values | `tests/test_reports.py::test_reports_redact_snippets_again`, `tests/test_smoke.py::test_unhandled_exception_returns_generic_error_without_details`, `tests/test_tfinal.py::test_malformed_json_is_rejected_without_side_effects` |
| Browser | CSP `default-src 'self'`, `frame-ancestors 'none'`, `nosniff`, `no-store` on the API; DOM built with `textContent` only | `tests/test_smoke.py::test_security_headers_on_every_response`, `tests/test_frontend.py::test_js_never_turns_data_into_html` |
| Audit | 18 action types; append-only; no passwords, tokens or secrets in details | `tests/test_repositories.py::test_audit_redacts_sensitive_keys_at_any_depth`, `tests/test_api_security_review.py::test_no_response_or_audit_entry_leaks_credentials` |
| Our own code | No SQL built at runtime, no `eval`/`shell=True`/`pickle`; the scanner finds nothing high or critical in its own code at the strictest settings | `tests/test_sql_literals.py::test_backend_sql_is_never_built_at_runtime`, `tests/test_self_scan.py::test_own_code_has_no_high_or_critical_findings` |
| Accessibility | Focus rings ≥ 3:1, text ≥ 4.5:1, every control reachable by keyboard, no horizontal scrolling at 375 px | `tests/test_frontend_css.py::test_focus_ring_is_visible`, `tests/test_frontend_css.py::test_table_wrap_clips_positioned_children`; [screenshots](screenshots/README.md) |

## 6. Threat model summary

The full STRIDE analysis is in [threat-model.md](threat-model.md). All 19 threats are mitigated, and
each row names the code and the tests that prove it.

| ID | Threat | Key evidence |
|---|---|---|
| TM-01 | Zip slip | `tests/test_safe_zip.py::test_nothing_written_outside_destination` |
| TM-02 | Zip bomb | `tests/test_upload_security.py::test_zip_bomb_exceeds_ratio_but_not_total_size` |
| TM-03 | Huge uploads, huge or many files, slow files | `tests/test_engine_robustness.py::test_a_file_that_runs_out_of_time_is_skipped_without_partial_findings` |
| TM-04 | Symlink entries | `tests/test_safe_zip.py::test_symlink_entry` |
| TM-05 | Authentication bypass | `tests/test_auth_api.py::test_forged_cookie_rejected` |
| TM-06 | Wrong role / IDOR | `tests/test_api_security_review.py::test_route_has_the_contract_guard` |
| TM-07 | CSRF | `tests/test_auth_api.py::test_wrong_csrf_rejected` |
| TM-08 | Brute force | `tests/test_auth_api.py::test_lockout_after_five_failures` |
| TM-09 | SQL injection in our app | `tests/test_repositories.py::test_sql_injection_in_username_is_just_data` |
| TM-10 | XSS in the findings view | `tests/test_frontend.py::test_markup_is_csp_compatible` |
| TM-11 | Secret leakage | `tests/test_reports.py::test_reports_never_contain_the_hardcoded_secret` |
| TM-12 | Audit log tampering | `tests/test_db_schema.py::test_audit_events_cannot_be_deleted` |
| TM-13 | Session hijack / fixation | `tests/test_auth_api.py::test_relogin_rotates_session` |
| TM-14 | Uploaded code executes on the server | `tests/test_engine_core.py::test_scanning_does_not_execute_code` |
| TM-15 | Clickjacking, MIME sniffing, caching | `tests/test_smoke.py::test_api_responses_are_not_cached` |
| TM-16 | Rule config tampering | `tests/test_admin_api.py::test_put_creates_a_new_version_with_diff` |
| TM-17 | Scan evasion by unparseable files | `tests/test_engine_core.py::test_bad_files_are_skipped_with_reason_and_scan_continues` |
| TM-18 | Suppression abuse | `tests/test_suppression_api.py::test_admin_unsuppress_revokes_and_keeps_history` |
| TM-19 | Account management abuse | `tests/test_user_admin.py::test_admins_cannot_disable_or_demote_themselves` |

**Residual risks** ([threat-model.md §5](threat-model.md#5-residual-risks-and-assumptions)):
- Rate limits are in memory and per process.
- The database file is trusted.
- Run one server process per database.
- The emergency database commands, for when no admin can sign in, are not audited. Normal account
  changes are made in the portal and are audited (TM-19).

## 7. What integration testing found

Running everything together, and following our own guides literally, found real problems after the
feature work was done. Each was fixed with a test:

| Problem | Found by | Fixed in |
|---|---|---|
| Report export had no rate limit | API security review | [#19](https://github.com/RayanAhmadKhan/securecode-gate/pull/19) |
| A 100 KB JavaScript file took 56 s to scan | Hostile-file probe of the engine | [#21](https://github.com/RayanAhmadKhan/securecode-gate/pull/21) |
| No limit on a whole scan: about 9 minutes for 2,000 small files | Review of #21 | [#21](https://github.com/RayanAhmadKhan/securecode-gate/pull/21) |
| Snippets taken from the wrong line after form feeds or U+2028 | Hostile-file probe | [#21](https://github.com/RayanAhmadKhan/securecode-gate/pull/21) |
| Rule-config errors echoed client input and showed Pydantic internals | Integration walkthrough | [#21](https://github.com/RayanAhmadKhan/securecode-gate/pull/21) |
| Focus rings at 2.1:1 contrast; pages up to 885 px wide on a 375 px phone | Browser accessibility audit | [#22](https://github.com/RayanAhmadKhan/securecode-gate/pull/22) |
| **Uploaded source code stayed on disk after a server crash** | Verifying the setup guide's recovery steps | [#24](https://github.com/RayanAhmadKhan/securecode-gate/pull/24) |
| Demo ZIPs not byte-identical across Python builds | Review of #26 | [#26](https://github.com/RayanAhmadKhan/securecode-gate/pull/26) |
| Creating an admin needed no confirmation; disabling, password resets and role changes were only possible through unaudited database commands | Checking the project against the brief | [#28](https://github.com/RayanAhmadKhan/securecode-gate/pull/28), [#29](https://github.com/RayanAhmadKhan/securecode-gate/pull/29) |
| The locked-account message said "temporarily", untrue for a disabled account | Reviews of #28 and #29 | [#28](https://github.com/RayanAhmadKhan/securecode-gate/pull/28), [#29](https://github.com/RayanAhmadKhan/securecode-gate/pull/29) |

Two earlier fixes came from code review: findings were kept for a failed scan
([#14](https://github.com/RayanAhmadKhan/securecode-gate/pull/14)), and SQL text was built with
f-strings ([#16](https://github.com/RayanAhmadKhan/securecode-gate/pull/16)).

## 8. Evaluation

### 8.1 Detection quality

Measured by [scripts/run_eval.py](../scripts/run_eval.py) on the labelled fixtures; the full tables
are in [evaluation.md](evaluation.md). The release check reproduced the same numbers on a fresh
clone ([release check §1](release-check.md#1-setup-and-tests)).

| Set | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| Core: seeded vulnerabilities and safe look-alikes | 74 | 0 | 0 | 1.00 | 1.00 |
| Full: plus the documented limitations | 74 | 3 | 7 | 0.96 | 0.91 |

**Per rule, full set:**
- Lowest precision: JS002 at 0.88, PY005 at 0.83, GEN001 at 0.90 (one false positive each).
- Lowest recall: PY001 at 0.75, JS001 at 0.78, JS004 at 0.86, PY002 at 0.89, PY003 at 0.91.

**What causes them:**
- **Misses** come from indirection the engine doesn't follow: `getattr(builtins, "eval")`,
  aliases, `window["eval"]`, `__import__("os")`, and queries built in helper functions.
- **False positives** come from intent the engine can't know: an MD5 cache key named "token", a
  hash under a key-like name, and a custom HTML escaper.

Each case is a fixture in `fixtures/limitations/`, shown with code in [rules.md](rules.md). The
page's examples are themselves checked against the engine:
`tests/test_rules_doc.py::test_example_matches_the_engine`,
`tests/test_rules_doc.py::test_documented_limitations_are_on_the_page`.

**Caveat:** the fixtures were written by the same team that wrote the rules. These numbers show
the rules do what they were designed to do; real-world code will produce more misses
([limitations §3](limitations-and-ethics.md#3-how-accurate-it-is)).

### 8.2 Latency

| Measure | Result | Evidence |
|---|---|---|
| Per file (parse + all rules + snippets), 30 files × 5 runs | mean 2.0 ms, p95 3.8 ms, max 43.4 ms | [evaluation.md](evaluation.md#scan-latency-per-file) |
| Same, rerun on the release clone | mean 1.6 ms, p95 3.0 ms | [release check §1](release-check.md#1-setup-and-tests) |
| Whole upload of the 7-file demo project, server side | 110 ms | [screenshot: "Duration 110 ms"](screenshots/guide-06-finding-details.png) |
| Worst case allowed | 10 s per file, 120 s per scan | `tests/test_engine_robustness.py::test_the_default_scan_budget` |

### 8.3 Test coverage

`python -m pytest --cov=backend --cov-report=term` on `d00277e` (v1.1; CI fails below 70 %):

| Package | Statements | Lines covered | Branches covered |
|---|---:|---:|---:|
| `api/` | 437 | 99.5 % | 98.3 % |
| `auth/` | 169 | 95.9 % | 88.6 % |
| `db/` | 353 | 97.2 % | 86.5 % |
| `engine/` | 1,503 | 96.4 % | 90.5 % |
| `reports/` | 70 | 100.0 % | 66.7 % |
| `upload/` | 202 | 95.5 % | 90.7 % |
| `main.py`, `config.py`, `errors.py` | 184 | 97.8 % | 91.7 % |
| **Total** | **2,918** | **97.1 %** (2,832) | **90.4 %** (819 / 906) |

The frontend's logic is tested separately with Node's test runner (`tests/js/*.test.mjs`, run by
`tests/test_frontend_js.py::test_js_behaviour`), and the UI was exercised end to end in a real
browser ([release check §2](release-check.md#2-the-demo)).

## 9. Test results

The [test plan](test-plan.md) has 53 rows in six groups: T1 seeded vulnerabilities, T2 precision,
T3 regression, T4 size limits, T5 malicious uploads, and T-final robustness and portal security.
**All 53 pass** against a real test run. The per-row table in [test-results.md](test-results.md)
is generated from pytest's own results by
[scripts/make_test_results.py](../scripts/make_test_results.py). A row passes only if every test it
cites ran and passed.

Four guards keep the documentation honest:
- every test cited in the plan, the threat model and this report must exist:
  `tests/test_test_results.py::test_every_cited_test_exists`,
  `tests/test_docs.py::test_every_cited_test_exists`;
- the snapshots of every fixture finding: `tests/test_t3_regression.py::test_engine_output_matches_snapshot`;
- the 36 examples on the rules page;
- the demo numbers the audience will see: `tests/test_demo_flow.py::test_the_whole_demo`.

Several changes were also **mutation-checked**: the protection was removed on purpose to confirm the
test then fails (recorded in PRs [#19](https://github.com/RayanAhmadKhan/securecode-gate/pull/19),
[#21](https://github.com/RayanAhmadKhan/securecode-gate/pull/21),
[#22](https://github.com/RayanAhmadKhan/securecode-gate/pull/22),
[#24](https://github.com/RayanAhmadKhan/securecode-gate/pull/24),
[#25](https://github.com/RayanAhmadKhan/securecode-gate/pull/25)).

## 10. Limitations

In short, from [limitations-and-ethics.md](limitations-and-ethics.md):
- **No real data-flow analysis.** Values through function calls are lost, branches are ignored, and
  untrusted input is recognised by name only.
- **Indirection hides calls**, such as `getattr` and aliases.
- **Narrow coverage.** Only `.py`, `.js`, `.mjs` and `.cjs`, and only the specific APIs each rule
  knows. No TypeScript, templates or dependency checks; no authorization or business-logic flaws.
- **Generic scoring.** Severity doesn't know whether code is reachable or is only a test.
- **Optimistic accuracy.** The figures come from our own fixtures (§8.1).
- **Operational limits** (§6): in-memory rate limits, one server process, findings kept until the
  database is reset.

**A clean report is not a statement that the code is secure.**

## 11. Team contributions

Each member worked only in their own area, on branches, through pull requests reviewed and merged
by another member (Rayan → Ikhlas → Dawood → Ghulam → Rayan), with CI on every PR. Figures are from
`git log` and GitHub as of `d00277e` (v1.1), excluding merge commits:

| Member | Area | Merged PRs | Commits | Lines added |
|---|---|---|---:|---:|
| **Rayan Ahmad Khan** | Backend, database, authentication, upload (FR-1), suppression API (FR-5), audit log, admin API | [#1](https://github.com/RayanAhmadKhan/securecode-gate/pull/1) auth, [#6](https://github.com/RayanAhmadKhan/securecode-gate/pull/6) upload and scans API, [#10](https://github.com/RayanAhmadKhan/securecode-gate/pull/10) suppression, admin and recovery, [#14](https://github.com/RayanAhmadKhan/securecode-gate/pull/14), [#16](https://github.com/RayanAhmadKhan/securecode-gate/pull/16), [#19](https://github.com/RayanAhmadKhan/securecode-gate/pull/19) API security review, [#24](https://github.com/RayanAhmadKhan/securecode-gate/pull/24) setup and admin guides, [#28](https://github.com/RayanAhmadKhan/securecode-gate/pull/28) account management API | 27 | 5,720 |
| **Ikhlas Ahmad** | Security engine: rules (FR-2), scoring (FR-3), findings (FR-4), rule config, fixtures, evaluation | [#2](https://github.com/RayanAhmadKhan/securecode-gate/pull/2) engine and Python rules, [#7](https://github.com/RayanAhmadKhan/securecode-gate/pull/7) remaining rules and scoring, [#11](https://github.com/RayanAhmadKhan/securecode-gate/pull/11) evaluation, [#21](https://github.com/RayanAhmadKhan/securecode-gate/pull/21) engine robustness, [#25](https://github.com/RayanAhmadKhan/securecode-gate/pull/25) rules and limitations docs | 16 | 6,785 |
| **Dawood Shahzad** | Frontend, reports (FR-6), dashboard, suppression UI | [#3](https://github.com/RayanAhmadKhan/securecode-gate/pull/3) UI shell, [#8](https://github.com/RayanAhmadKhan/securecode-gate/pull/8) history and findings views, [#12](https://github.com/RayanAhmadKhan/securecode-gate/pull/12) reports, suppression and admin UI, [#22](https://github.com/RayanAhmadKhan/securecode-gate/pull/22) accessibility, [#26](https://github.com/RayanAhmadKhan/securecode-gate/pull/26) user guide and demo, [#29](https://github.com/RayanAhmadKhan/securecode-gate/pull/29) account management UI | 19 | 6,595 |
| **Ghulam Dastgir** | Tests, CI, threat model, documentation, QA, release | [#4](https://github.com/RayanAhmadKhan/securecode-gate/pull/4) threat model and test infrastructure, [#5](https://github.com/RayanAhmadKhan/securecode-gate/pull/5), [#9](https://github.com/RayanAhmadKhan/securecode-gate/pull/9) T1/T4/T5 and CI, [#13](https://github.com/RayanAhmadKhan/securecode-gate/pull/13) T3/T-final and self-scan, [#15](https://github.com/RayanAhmadKhan/securecode-gate/pull/15), [#17](https://github.com/RayanAhmadKhan/securecode-gate/pull/17), [#23](https://github.com/RayanAhmadKhan/securecode-gate/pull/23) test results and integration, [#27](https://github.com/RayanAhmadKhan/securecode-gate/pull/27) final report and v1.0, the v1.1 update | 24 | 6,579 |

Every member also reviewed and merged a teammate's PRs, and several reviews changed the code before
merging: the whole-scan budget (#21), the `--workers` warning (#24), deterministic ZIPs (#26), and an
accurate locked-account message (#28, #29).

## 12. Release and reproduction

v1.0 and v1.1 each passed the [release check](release-check.md): a fresh clone set up by following
[setup-guide.md](setup-guide.md) exactly, all tests, the evaluation, and the full demo in a browser.
v1.1 also checked the new account management in a browser.

To reproduce the numbers in this report from a clone:

```powershell
python scripts/make_malicious_zips.py
python -m pytest -q --cov=backend --cov-report=term --junitxml=results.xml   # tests and coverage
python scripts/make_test_results.py results.xml                                # the 52 plan rows
python scripts/run_eval.py --output eval.md                                     # precision, recall, latency
```
