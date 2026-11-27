# SecureCode Gate — Contracts

This file is the source of truth for the API, data model, roles, error codes and audit events.
If you change a contract, update this file in the same PR and call it out in the PR description.

Conventions:
- All IDs are server-generated uuid4 strings. Clients never choose IDs.
- Timestamps are ISO-8601 UTC strings, e.g. `"2026-11-22T14:05:09Z"`.
- All API paths are under `/api` and exchange JSON (except the upload, which is multipart).

---

## 1. Roles

| Role | Can do |
|---|---|
| `admin` | Everything an analyst can, plus manage users, change rule config/thresholds, view audit log, un-suppress |
| `analyst` | Upload/scan, view own and all scans, suppress findings, export reports |
| `viewer` | Read-only view of scans and findings. Cannot upload, suppress, export, or see audit/admin |

Authorization is enforced on the **server** by FastAPI dependencies (`require_role(...)`), never only
in the UI. A request with the wrong role gets a generic `403 FORBIDDEN`, an `access.denied` audit
event is written, and the response never reveals whether the target record exists.

---

## 2. Errors

Every error has exactly this shape:
```json
{"error": {"code": "FORBIDDEN", "message": "You do not have permission to perform this action."}}
```
Messages are fixed strings written by us. They never contain stack traces, SQL, file system paths,
tokens, or echoed user input. Unhandled exceptions return `500 INTERNAL_ERROR` and are logged
server-side only.

| Code | HTTP | When |
|---|---|---|
| `AUTH_REQUIRED` | 401 | No session, or the session has expired |
| `INVALID_CREDENTIALS` | 401 | Wrong username or password (same message for both) |
| `ACCOUNT_LOCKED` | 423 | 5 failed logins → locked for 15 min |
| `FORBIDDEN` | 403 | Logged in but wrong role |
| `CSRF_FAILED` | 403 | Missing or wrong `X-CSRF-Token` on POST/PUT/DELETE |
| `RATE_LIMITED` | 429 | Rate limit exceeded (response includes `Retry-After` header) |
| `NOT_FOUND` | 404 | Record or route does not exist |
| `VALIDATION_ERROR` | 422 | Request body/query failed validation (message names fields only) |
| `UPLOAD_NOT_ZIP` | 415 | Magic bytes are not `PK\x03\x04` |
| `UPLOAD_TOO_LARGE` | 413 | ZIP > 10 MB, or total uncompressed > 50 MB |
| `ZIP_BOMB_SUSPECTED` | 400 | An entry's compression ratio > 100:1 |
| `ZIP_PATH_TRAVERSAL` | 400 | Absolute path, `..` segment, or drive letter in an entry name |
| `ZIP_SYMLINK` | 400 | Entry is a symbolic link |
| `ZIP_TOO_MANY_FILES` | 400 | More than 2,000 entries |
| `ZIP_CORRUPT` | 400 | ZIP cannot be read |
| `NO_SUPPORTED_FILES` | 400 | No `.py .js .mjs .cjs` files in the ZIP |
| `INTERNAL_ERROR` | 500 | Anything unexpected |
| `NOT_IMPLEMENTED` | 501 | Temporary — skeleton stubs only; removed as endpoints are built |

Code: `backend/app/errors.py` (`ErrorCode`, `ApiError`). Raise `ApiError(status, ErrorCode.X, "message")`.

---

## 3. Sessions and CSRF

- Cookie `scg_session`: HttpOnly, SameSite=Strict, Secure unless the host is localhost
  (`SCG_COOKIE_SECURE=auto|true|false`). Value is a random 32-byte token (`secrets.token_urlsafe(32)`).
- The DB stores only `sha256(token)` as `sessions.id`; the raw token is never stored or logged.
- Expiry: 30 min idle (sliding `expires_at`), 8 h absolute from `created_at`. Both configurable.
- Every POST/PUT/DELETE must send header `X-CSRF-Token` equal to the session's `csrf_token`,
  which is returned by `/auth/login` and `/auth/me`. Mismatch → `403 CSRF_FAILED`.
- Lockout: 5 consecutive failed logins → `locked_until = now + 15 min`; success resets the counter.
  While locked, `423 ACCOUNT_LOCKED` is returned only when the correct password is given; wrong
  guesses keep getting `401 INVALID_CREDENTIALS`, so the lock does not reveal that the account exists.
- Login rate limit key is `<ip>|<lowercased username>`; exceeding it returns `429` with `Retry-After`.
- Code: `backend/app/auth/dependencies.py` — `get_session` (401 + CSRF check on POST/PUT/PATCH/DELETE)
  and `require_role(*roles)` (403 + `access.denied` audit). Use them on every protected route.

---

## 4. Upload limits

| Setting | Default | Env var |
|---|---|---|
| ZIP size | 10 MB | `SCG_MAX_ZIP_BYTES` |
| Total uncompressed | 50 MB | `SCG_MAX_UNCOMPRESSED_BYTES` |
| Entries | 2,000 | `SCG_MAX_ZIP_ENTRIES` |
| Compression ratio per entry | 100:1 | `SCG_MAX_COMPRESSION_RATIO` |

- Check magic bytes `PK\x03\x04`, not just the extension.
- Reject absolute paths, `..` segments, drive letters, and symlinks.
- Only `.py .js .mjs .cjs` are analyzed; other files are ignored and counted.
- Extract into a server-generated temp dir under `SCG_UPLOAD_TMP_DIR` and **delete it after the scan**
  (in a `finally` block). A crash skips that `finally`, so at startup the server also deletes every
  leftover `scan-<32 hex>` folder there. We keep only findings (with redacted snippets) and the ZIP's sha256.

How it is enforced (`backend/app/upload/receive.py`, `backend/app/upload/safe_zip.py`):
- The body is read only **after** login, CSRF and role checks. A `Content-Length` above
  10 MB + 64 KB (multipart overhead) is rejected before reading; a chunked body is counted while
  streaming and cut off at the same limit. The file part itself must be ≤ 10 MB.
- Every entry is checked from the central directory before anything is written: count, name
  (also rejects `\`-style `..`, `:` and control characters → `ZIP_PATH_TRAVERSAL`), symlink mode,
  ratio, and declared total. Sizes are counted again while extracting, because headers can lie.
- Encrypted entries, unsupported compression, duplicate names, or a file and a folder with the
  same name → `ZIP_CORRUPT`. A ZIP with no entries has no `PK\x03\x04` header → `UPLOAD_NOT_ZIP`.
- Only analysed files are extracted. The client's file name is never used as a path; it is kept,
  reduced to its last component without control characters (max 200 chars), for display only.

---

## 5. Finding (engine output)

`backend/app/engine/models.py`:
```python
@dataclass
class Finding:
    rule_id: str          # e.g. "PY001"
    rule_name: str        # e.g. "Use of eval/exec"
    rule_version: str     # e.g. "1.0"
    language: str         # "python" | "javascript"
    file_path: str        # relative path inside the upload, POSIX style
    line: int             # 1-based
    column: int           # 0-based
    end_line: int
    snippet: str          # the offending line(s), max 200 chars, secrets REDACTED
    severity: str         # "critical" | "high" | "medium" | "low"
    confidence: str       # "high" | "medium" | "low"
    message: str          # WHY this was flagged, specific (not just "unsafe")
    recommendation: str   # how to fix
    cwe: str              # e.g. "CWE-95"
    evidence: dict        # reasons used for scoring
    fingerprint: str      # sha256(rule_id + file_path + normalized snippet) — stable across rescans
```

Example:
```json
{
  "rule_id": "PY001",
  "rule_name": "Use of eval/exec",
  "rule_version": "1.0",
  "language": "python",
  "file_path": "app/handlers.py",
  "line": 42,
  "column": 11,
  "end_line": 42,
  "snippet": "result = eval(request.args.get('expr'))",
  "severity": "critical",
  "confidence": "high",
  "message": "eval() is called with a value read from request input, so a user can run arbitrary Python code.",
  "recommendation": "Do not evaluate user input. Use ast.literal_eval for literals, or parse the input explicitly.",
  "cwe": "CWE-95",
  "evidence": {"call": "eval", "arg_kind": "request_input", "source": "request.args"},
  "fingerprint": "3f6c1e0b8a9d4f2e7c5b1a0d9e8f7c6b5a4d3c2b1a0f9e8d7c6b5a4d3c2b1a0f"
}
```

Engine entry point: `scan_directory(path, rule_config) -> list[Finding]` in `engine/runner.py`.
It is pure: it reads files under `path` only, never executes them, and skips files that fail to parse.

---

## 6. Rules

| ID | Pattern | Default severity | CWE |
|---|---|---|---|
| PY001 | `eval()` / `exec()` / `compile()` on non-literal | critical | CWE-95 |
| PY002 | SQL built with `+`, `%`, `.format`, f-string passed to `execute()` | high | CWE-89 |
| PY003 | `subprocess.*(..., shell=True)`, `os.system`, `os.popen` | high | CWE-78 |
| PY004 | `pickle.load(s)`, `yaml.load` without SafeLoader, `marshal.loads` | high | CWE-502 |
| PY005 | `hashlib.md5`/`sha1` (higher confidence if near "password") | medium | CWE-327 |
| PY006 | `requests.*(verify=False)` | medium | CWE-295 |
| JS001 | `eval()`, `new Function()`, `setTimeout/setInterval` with string arg | critical | CWE-95 |
| JS002 | `.innerHTML =`, `.outerHTML =`, `document.write()` with non-literal | high | CWE-79 |
| JS003 | `child_process.exec/execSync` with concatenated/template string | high | CWE-78 |
| JS004 | SQL string concatenation/template passed to `.query()` | high | CWE-89 |
| GEN001 | Hardcoded secret: name like key/secret/token/password assigned a high-entropy string literal | high | CWE-798 |

Each rule has: id, name, version, language, default severity, cwe, description.

**Confidence:** argument is a string literal → `low` (or no finding where noted); a variable or
attribute → `medium`; built from concatenation/format/f-string/template, or from
request/input/argv → `high`. Every finding's `evidence` records which of these applied.

Implementation (`backend/app/engine/scoring.py`): `evidence.arg_kind` is one of `literal`, `variable`,
`attribute`, `subscript`, `call_result`, `expression` (medium), `concatenation`, `f-string`,
`template`, `format`, `percent_format`, `join`, `untrusted_input` (high), and
`evidence.confidence_reason` explains it in words. Untrusted sources: Python `request.*`, `input()`,
`sys.argv`; JavaScript `req.query/body/params/headers/cookies`, `location.*`,
`document.URL/cookie/referrer`, `process.argv`.

Rule-specific notes:
- Literal arguments are not reported for PY001, PY002, JS001 (eval / Function), JS002, JS003, JS004.
  `shell=True` with a literal command (PY003) and a string literal passed to `setTimeout`/`setInterval`
  (JS001) are reported with `low` confidence.
- PY003: any truthy constant (`shell=1`) counts as `shell=True`; a non-constant `shell=flag` is
  reported with confidence capped at `medium`.
- PY005 has no argument kind: `high` when the call is near names like password/pwd/secret/token,
  otherwise `medium`; `usedforsecurity=False` is not reported.
- PY006: `high` for `requests.*` / `httpx.*` calls, `medium` for other `.get()/.post()...` calls.
- JS004: a dynamic `.query()` argument is reported only if its text contains SQL keywords or it
  comes from untrusted input; `.query()` is a common non-SQL method name in JavaScript (search
  indexes, GraphQL clients). Evidence has `sql_keywords: true|false`.
- Measured precision/recall and the known false positives/negatives are in `docs/evaluation.md`
  (generated by `scripts/run_eval.py`; the cases live in `fixtures/limitations/`).
- GEN001 runs on Python and JavaScript. It needs a secret-like name (password/secret/token/
  credential or api+key → `strong`; key/api/auth alone → `weak`) **and** a string literal of at
  least 16 characters with Shannon entropy ≥ 3.5, at least two character classes, no spaces,
  brackets, quotes or backslashes, not a URL without credentials, and not a placeholder
  (`changeme`, `xxx`, `<your-key>`, `${VAR}`, `example` …), not an environment variable name
  (`DJANGO_SECRET_KEY`) and not plain lowercase words joined by separators
  (`/accounts/password/reset/`, `app.session.token`). Weak names also need a digit and
  entropy ≥ 4.0. Confidence: `high` for a strong name with entropy ≥ 4.0, else `medium`. Evidence
  holds the name, length and entropy; the value itself is never stored and is blanked out of the snippet.

---

## 7. Rule config (admin-editable, versioned)

```json
{
  "version": 3,
  "min_confidence": "medium",
  "rules": {
    "PY001": {"enabled": true, "severity": "critical"},
    "PY005": {"enabled": false, "severity": "medium"}
  }
}
```
- Every change inserts a new `rule_configs` row (the DB rejects UPDATE on that table) and writes a
  `config.change` audit event.
- Each scan stores the `rule_config_version` it used, so results are reproducible.
- Findings with confidence below `min_confidence` are dropped.
- Validation (`backend/app/engine/rule_config.py`, Pydantic): unknown keys are rejected (a typo like
  `"enable"` is an error, not ignored), `enabled` must be a real boolean, `severity` and
  `min_confidence` must come from the fixed sets, `version` ≥ 1, at most 200 rule entries. Unknown
  rule ids are rejected when saving a config (`load_rule_config`), but the engine ignores them in an
  already-stored config so old versions keep working. Rules missing from a config run enabled at
  their default severity; a missing `severity` means the default. Error messages name the fields,
  never the submitted values.
- `default_config()` (version 1) enables every registered rule at its default severity with
  `min_confidence: "low"`.

---

## 8. Database tables

Defined in `backend/app/db/schema.sql` (applied automatically on startup).

| Table | Columns |
|---|---|
| `users` | id, username UNIQUE, password_hash, role (`admin`/`analyst`/`viewer`), failed_logins, locked_until, created_at |
| `sessions` | id (= sha256 of token), user_id, csrf_token, created_at, expires_at |
| `scans` | id, owner_id, original_filename, sha256, size_bytes, file_count, status (`queued`/`completed`/`rejected`/`failed`), error_code, rule_config_version, engine_version, started_at, finished_at, duration_ms, files_ignored, skipped_json |
| `findings` | id, scan_id, rule_id, rule_name, rule_version, language, file_path, line, "column", end_line, snippet, severity, confidence, message, recommendation, cwe, evidence_json, fingerprint, status (`open`/`suppressed`) |
| `suppressions` | id, finding_id, fingerprint, reason (10–500 chars), created_by, created_at, revoked_by, revoked_at |
| `rule_configs` | version PK, config_json, changed_by, changed_at, change_note |
| `audit_events` | id AUTOINCREMENT, ts, actor_id, actor_role, action, target_type, target_id, outcome (`success`/`denied`/`error`), ip, details_json |

Rules:
- **Parameterized queries only** (`?` placeholders). Never f-strings or concatenation in SQL.
- `column` is an SQL keyword: write it as `"column"` in queries.
- `audit_events` is append-only: triggers `BEFORE UPDATE` / `BEFORE DELETE` raise
  `RAISE(ABORT, 'audit log is append-only')`.
- Suppressions are never deleted; un-suppressing sets `revoked_by` / `revoked_at`. Enforced by
  triggers: `DELETE` aborts ("suppressions are never deleted") and an `UPDATE` may only set the
  revoke columns, once. A partial unique index allows one active suppression per fingerprint.
- On startup, scans still `queued` (interrupted by a crash/restart) are set to `failed` with
  `error_code: "INTERNAL_ERROR"` and audited as `scan.failed` (`backend/app/db/recovery.py`).
  This assumes a single server process.

---

## 9. Audit events

Actions (exact strings): `login.success`, `login.failure`, `logout`, `scan.submit`, `scan.rejected`,
`scan.completed`, `scan.failed`, `finding.suppress`, `finding.unsuppress`, `report.export`,
`config.change`, `user.create`, `user.disable`, `user.enable`, `user.role_change`,
`user.password_reset`, `access.denied`, `ratelimit.hit`.

Never put passwords, tokens, session ids, or raw secrets in `details_json`.

Example (as returned by `GET /api/admin/audit`):
```json
{
  "id": 118,
  "ts": "2026-11-22T14:07:31Z",
  "actor_id": "6c1f7a52-2f0e-4b8e-9a5c-0d6c1b2a3e4f",
  "actor_role": "viewer",
  "action": "access.denied",
  "target_type": "scan",
  "target_id": "9b2d4c1e-7f3a-4e5b-8c6d-1a2b3c4d5e6f",
  "outcome": "denied",
  "ip": "127.0.0.1",
  "details": {"method": "GET", "path": "/api/scans/9b2d4c1e-7f3a-4e5b-8c6d-1a2b3c4d5e6f/report", "required_roles": ["analyst", "admin"]}
}
```

---

## 10. API

| Method | Path | Roles |
|---|---|---|
| POST | /auth/login | public (rate limited: 5/min per IP+username) |
| POST | /auth/logout | any logged in |
| GET | /auth/me | any logged in |
| POST | /scans (multipart `file`) | analyst, admin (rate limited: 10/min per user) |
| GET | /scans?status=&q= | all roles |
| GET | /scans/{id} | all roles |
| GET | /scans/{id}/findings?severity=&confidence=&rule_id=&status= | all roles |
| POST | /findings/{id}/suppress | analyst, admin |
| POST | /findings/{id}/unsuppress | admin |
| GET | /scans/{id}/report?format=json\|sarif | analyst, admin (rate limited: 30/min per user) |
| GET / PUT | /admin/rules | admin |
| GET | /admin/audit?action=&actor=&limit= | admin |
| GET / POST | /admin/users | admin |
| POST | /admin/users/{id}/disable, /enable, /role, /password | admin |

All POST/PUT requests need the `X-CSRF-Token` header (except `/auth/login`, which has no session yet).

### POST /api/auth/login
Request:
```json
{"username": "analyst1", "password": "correct horse battery staple"}
```
Response `200` (sets cookie `scg_session`):
```json
{
  "user": {"id": "a1b2c3d4-...", "username": "analyst1", "role": "analyst"},
  "csrf_token": "q8Jx2...Zr4"
}
```
Errors: `401 INVALID_CREDENTIALS` (same message whether the username or the password is wrong),
`423 ACCOUNT_LOCKED`, `429 RATE_LIMITED`, `422 VALIDATION_ERROR`.

### POST /api/auth/logout
No body. Response `204` (session deleted, cookie cleared). Audit `logout`.

### GET /api/auth/me
Response `200`: same shape as the login response. Errors: `401 AUTH_REQUIRED`.

### POST /api/scans
Multipart form field `file` (the ZIP). The scan runs synchronously.

Response `201`:
```json
{
  "id": "9b2d4c1e-7f3a-4e5b-8c6d-1a2b3c4d5e6f",
  "owner_id": "a1b2c3d4-...",
  "original_filename": "shop-backend.zip",
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "size_bytes": 184320,
  "file_count": 37,
  "status": "completed",
  "error_code": null,
  "rule_config_version": 3,
  "engine_version": "0.1.0",
  "started_at": "2026-11-22T14:05:09Z",
  "finished_at": "2026-11-22T14:05:10Z",
  "duration_ms": 812,
  "files_ignored": 5,
  "skipped_files": [{"path": "app/legacy.py", "reason": "syntax_error"}],
  "summary": {"critical": 1, "high": 4, "medium": 2, "low": 0, "suppressed": 1}
}
```
- `summary` is computed from findings (not a DB column): **open** findings per severity, plus the
  number of suppressed findings.
- `file_count` = analysable files extracted; `files_ignored` = other files in the ZIP.
- `skipped_files` = analysable files the engine could not read or parse (`syntax_error`,
  `not_utf8`, `binary`, `unparseable`, `unreadable`, `symlink`, `rule_error:<id>`, `too_large` for
  files over 1 MB, `timeout` for files that used up the engine's 10 s per-file budget,
  `scan_timeout` for files not analysed because the whole scan used up its 120 s budget), at most
  200 entries. They are shown so an unparseable file cannot silently hide findings. A `timeout` or
  `scan_timeout` file keeps none of its findings; findings of files analysed before the cut-off are kept.
- The scan always uses the **current** rule config. If none exists yet, version 1 (all rules
  enabled at their default severity) is created and audited as `config.change`.

A rejected upload returns the matching error (e.g. `400 ZIP_PATH_TRAVERSAL`) **and** a scan row is
stored with `status: "rejected"` and that `error_code`, plus `scan.submit` and `scan.rejected` audit
events. The `scan.rejected` details include `error_code` and `filename`. If the upload was cut off
before it was read completely, `sha256` is `""` and `original_filename` may be `"(unknown)"`.

If the engine or storage fails, the scan is stored as `failed` with `error_code: "INTERNAL_ERROR"`,
a `scan.failed` event is written, and the response is a generic `500 INTERNAL_ERROR`.

Other errors: `401 AUTH_REQUIRED`, `403 FORBIDDEN` (viewer), `403 CSRF_FAILED`, `429 RATE_LIMITED`
(10 uploads/min per user, with `Retry-After`), `422 VALIDATION_ERROR` (no `file` field).

### GET /api/scans?status=completed&q=shop&limit=100
`q` matches `original_filename` case-insensitively (plain text, no wildcards, max 100 chars).
`status` must be one of the four statuses. `limit` 1–500, default 100. Newest first. Response `200`:
```json
{"items": [ { "...scan object as above..." } ]}
```

### GET /api/scans/{id}
Response `200`: one scan object. Unknown **and** malformed ids both get the same `404 NOT_FOUND`.
All roles may read all scans, so there is no per-record 403 here; the role check runs before the
lookup, so a 403 never depends on whether the id exists.

### GET /api/scans/{id}/findings?severity=high&confidence=&rule_id=&status=open
Response `200`:
```json
{
  "items": [
    {
      "id": "f0e1d2c3-...",
      "scan_id": "9b2d4c1e-...",
      "rule_id": "PY002",
      "rule_name": "SQL built from strings",
      "rule_version": "1.0",
      "language": "python",
      "file_path": "app/db.py",
      "line": 17,
      "column": 4,
      "end_line": 17,
      "snippet": "cur.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")",
      "severity": "high",
      "confidence": "high",
      "message": "SQL query is built by concatenating a variable, so input can change the query.",
      "recommendation": "Use parameterized queries: cur.execute(\"... WHERE name = ?\", (name,)).",
      "cwe": "CWE-89",
      "evidence": {"call": "execute", "arg_kind": "concatenation"},
      "fingerprint": "7d9a...",
      "status": "suppressed",
      "suppression": {
        "reason": "Test-only helper, never deployed; tracked in issue #12.",
        "created_by": "analyst1",
        "created_at": "2026-11-22T15:00:00Z"
      }
    }
  ]
}
```
`suppression` is `null` for open findings. Findings are ordered most severe first, then by file,
line and column. Filters must be valid values (`severity`, `confidence`, `status` from their fixed
sets; `rule_id` like `PY002`), otherwise `422 VALIDATION_ERROR`. Unknown scan → `404 NOT_FOUND`.

### POST /api/findings/{id}/suppress
Request:
```json
{"reason": "Test-only helper, never deployed; tracked in issue #12.", "confirm": true}
```
Analyst/admin. `reason` 10–500 chars **after trimming** spaces, no control characters (newlines
and tabs are fine); `confirm` must be exactly `true`; no other fields. Response `200`: the updated
finding object, with `suppression: {reason, created_by (username), created_at}`.

Suppression is stored by **fingerprint**: every finding with that fingerprint is marked
`suppressed`, in existing scans and in every later scan of the same code (shown with the same
who/why). Changed code has a new fingerprint and is reported again. Audit `finding.suppress` with
`scan_id`, `rule_id`, `fingerprint`, `reason` and `findings_affected`.
Errors: `422 VALIDATION_ERROR` (bad body, or "This finding is already suppressed."),
`403 FORBIDDEN` (viewer), `403 CSRF_FAILED`, `404 NOT_FOUND` (unknown or malformed id).

### POST /api/findings/{id}/unsuppress
Request: `{"confirm": true}`. **Admin only.** Revokes the active suppression for the finding's
fingerprint (the row is kept as history with `revoked_by`/`revoked_at`) and reopens every finding
with that fingerprint. Response `200`: the updated finding (`status: "open"`, `suppression: null`).
Audit `finding.unsuppress` with the original reason and who suppressed it. Not suppressed →
`422 VALIDATION_ERROR` ("This finding is not suppressed.").

### GET /api/scans/{id}/report?format=json|sarif
Analyst/admin only. Returns a file download (`Content-Disposition: attachment`). Audit `report.export`.
Rate limited per user (`SCG_EXPORT_RATE_LIMIT_PER_MINUTE`, default 30): building a report reads every
finding of the scan, so one account cannot hammer it. Exceeding it returns `429 RATE_LIMITED` with
`Retry-After` and is audited as `ratelimit.hit`.

JSON report:
```json
{
  "report_version": "1.0",
  "generated_at": "2026-11-22T15:10:00Z",
  "tool": {"name": "SecureCode Gate", "engine_version": "0.1.0"},
  "scan": { "...scan object..." },
  "rule_config_version": 3,
  "summary": {"critical": 1, "high": 4, "medium": 2, "low": 0, "suppressed": 1},
  "findings": [ { "...finding object..." } ]
}
```

SARIF 2.1.0 (abbreviated):
```json
{
  "version": "2.1.0",
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "runs": [{
    "tool": {"driver": {
      "name": "SecureCode Gate",
      "version": "0.1.0",
      "rules": [{
        "id": "PY002",
        "name": "SQL built from strings",
        "shortDescription": {"text": "SQL query built with string operations"},
        "help": {"text": "Use parameterized queries."},
        "properties": {"security-severity": "8.0"}
      }]
    }},
    "properties": {"rule_config_version": 3, "engine_version": "0.1.0"},
    "results": [{
      "ruleId": "PY002",
      "level": "error",
      "message": {"text": "SQL query is built by concatenating a variable, so input can change the query."},
      "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "app/db.py"},
        "region": {"startLine": 17, "startColumn": 5}
      }}],
      "partialFingerprints": {"primaryLocationLineHash": "7d9a..."},
      "suppressions": [{"kind": "external", "justification": "Test-only helper, never deployed; tracked in issue #12."}]
    }]
  }]
}
```
Level mapping: critical/high → `error`, medium → `warning`, low → `note`.
SARIF `startColumn` is 1-based (finding `column` + 1). `suppressions` appears only on suppressed results.

### GET /api/admin/rules
Response `200`:
```json
{
  "version": 3,
  "config": {"min_confidence": "medium", "rules": {"PY001": {"enabled": true, "severity": "critical"}}},
  "changed_by": "admin",
  "changed_at": "2026-11-22T13:00:00Z",
  "change_note": "Lower PY005 to low for the demo project"
}
```

### PUT /api/admin/rules
Request (the server assigns the new version number):
```json
{
  "config": {"min_confidence": "medium", "rules": {"PY005": {"enabled": true, "severity": "low"}}},
  "change_note": "Lower PY005 to low for the demo project",
  "confirm": true
}
```
Response `200`: the new config in the GET shape. Audit `config.change` with a before/after diff:
```json
{"from_version": 2, "to_version": 3, "change_note": "Lower PY005 to low for the demo project",
 "changes": {"min_confidence": ["low", "medium"], "PY005": {"severity": ["medium", "low"]}}}
```
- PUT is a **full replacement**: rules left out run enabled at their default severity (they do
  not keep the previous version's values). The stored version lists every rule explicitly.
- Validated by `backend/app/engine/rule_config.py` (unknown rule ids and keys rejected, strict
  booleans, fixed severity/confidence sets); `change_note` 3–500 chars; `confirm` must be `true`.
  A config identical to the current one is rejected. Errors are `422 VALIDATION_ERROR` naming fields.
- Older versions are never changed, and every scan keeps the `rule_config_version` it used.

### GET /api/admin/audit?action=access.denied&actor=analyst&outcome=denied&limit=100&before_id=500
Newest first. `action` must be one of the audit actions; `actor` matches a user id **or** username;
`outcome` is `success|denied|error`; `limit` 1–500 (default 100); `before_id` returns older events
(paging). Response `200`: `{"items": [...], "next_before_id": 412}` (`null` when there are no more).
Each event includes `actor_username`.

### POST /api/admin/users
Request:
```json
{"username": "viewer2", "password": "a-long-unique-passphrase", "role": "viewer", "confirm": true}
```
Username 3–32 chars `[A-Za-z0-9_.-]`; password at least 12 characters and at most 72 bytes;
role one of the three roles; `confirm` must be `true`; no other fields.
Response `201`: `{"id": "...", "username": "viewer2", "role": "viewer", "created_at": "..."}`.
Usernames are unique **ignoring case** (`Admin` is refused if `admin` exists) →
`422 VALIDATION_ERROR` "That username is already taken.". Audit `user.create` with username and
role only (never the password).

### GET /api/admin/users
Response `200`: `{"items": [{"id", "username", "role", "created_at", "status"}]}`, oldest first.
`status` is `active`, `locked` (too many wrong passwords; lifts by itself) or `disabled` (by an
admin). Never the password hash.

### Account changes: POST /api/admin/users/{id}/disable · /enable · /role · /password
High-impact, so every request needs `"confirm": true` (and the CSRF header). Bodies:
`/disable` and `/enable` `{"confirm": true}`; `/role` `{"role": "viewer|analyst|admin", "confirm": true}`;
`/password` `{"password": "...", "confirm": true}` (same password policy as creation).
Response `200`: the user as in the list. Unknown id → generic `404 NOT_FOUND`.

| Endpoint | Effect | Audit (details) |
|---|---|---|
| `/disable` | Sign-in refused (`423 ACCOUNT_LOCKED`), and every session of the account ends at once | `user.disable` (`username`, `role`, `signed_out`) |
| `/enable` | Clears an admin disable or a lockout, and the wrong-password count | `user.enable` (`username`, `was`) |
| `/role` | New role from the account's next request (no sign-out needed) | `user.role_change` (`username`, `from`, `to`) |
| `/password` | New password; every session ends; clears a lockout but not a disable | `user.password_reset` (`username`, `signed_out`), never the password |

Refused with `422 VALIDATION_ERROR`:
- disabling or changing the role of **your own** account (a password reset of your own account is
  allowed and signs you out);
- disabling or demoting the **last enabled admin**;
- a change that changes nothing (already disabled, already active, the same role);
- a password that breaks the policy.
