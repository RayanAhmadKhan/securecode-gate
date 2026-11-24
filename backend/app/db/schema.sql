-- SecureCode Gate schema. Idempotent: safe to run on every startup.
-- Conventions: ids are server-generated uuid4 TEXT; timestamps are ISO-8601 UTC TEXT
-- ("2026-11-22T14:05:09Z"); JSON columns hold serialized objects.
-- Note: "column" is an SQL keyword — always quote it as "column" in queries.

CREATE TABLE IF NOT EXISTS users (
    id              TEXT PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    failed_logins   INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT,
    created_at      TEXT NOT NULL
);

-- id = sha256 hex of the session token; the raw token exists only in the cookie.
-- expires_at slides forward on activity (idle TTL) but never past created_at + absolute TTL.
CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS rule_configs (
    version      INTEGER PRIMARY KEY,
    config_json  TEXT NOT NULL,
    changed_by   TEXT REFERENCES users(id),
    changed_at   TEXT NOT NULL,
    change_note  TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS scans (
    id                   TEXT PRIMARY KEY,
    owner_id             TEXT NOT NULL REFERENCES users(id),
    original_filename    TEXT NOT NULL,
    sha256               TEXT NOT NULL,
    size_bytes           INTEGER NOT NULL,
    file_count           INTEGER NOT NULL DEFAULT 0,
    status               TEXT NOT NULL CHECK (status IN ('queued', 'completed', 'rejected', 'failed')),
    error_code           TEXT,
    rule_config_version  INTEGER REFERENCES rule_configs(version),
    engine_version       TEXT NOT NULL,
    started_at           TEXT NOT NULL,
    finished_at          TEXT,
    duration_ms          INTEGER,
    -- Files in the ZIP that are not .py/.js/.mjs/.cjs (counted, never extracted).
    files_ignored        INTEGER NOT NULL DEFAULT 0,
    -- Source files the engine could not analyse: [{"path": ..., "reason": ...}], capped.
    -- Shown to analysts so an unparseable file can't silently hide findings.
    skipped_json         TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_scans_owner ON scans(owner_id);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);

CREATE TABLE IF NOT EXISTS findings (
    id              TEXT PRIMARY KEY,
    scan_id         TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    rule_id         TEXT NOT NULL,
    rule_name       TEXT NOT NULL,
    rule_version    TEXT NOT NULL,
    language        TEXT NOT NULL CHECK (language IN ('python', 'javascript')),
    file_path       TEXT NOT NULL,
    line            INTEGER NOT NULL,
    "column"        INTEGER NOT NULL,
    end_line        INTEGER NOT NULL,
    snippet         TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    confidence      TEXT NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    message         TEXT NOT NULL,
    recommendation  TEXT NOT NULL,
    cwe             TEXT NOT NULL,
    evidence_json   TEXT NOT NULL DEFAULT '{}',
    fingerprint     TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'suppressed'))
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);

-- Suppressions are never deleted; un-suppressing sets revoked_by / revoked_at.
CREATE TABLE IF NOT EXISTS suppressions (
    id           TEXT PRIMARY KEY,
    finding_id   TEXT NOT NULL REFERENCES findings(id),
    fingerprint  TEXT NOT NULL,
    reason       TEXT NOT NULL CHECK (length(reason) BETWEEN 10 AND 500),
    created_by   TEXT NOT NULL REFERENCES users(id),
    created_at   TEXT NOT NULL,
    revoked_by   TEXT REFERENCES users(id),
    revoked_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_suppressions_fingerprint ON suppressions(fingerprint);
-- At most one active (not revoked) suppression per fingerprint, even under concurrent requests.
CREATE UNIQUE INDEX IF NOT EXISTS idx_suppressions_one_active
    ON suppressions(fingerprint) WHERE revoked_at IS NULL;

-- Suppressions are a record of decisions: they are never deleted, and the only allowed change
-- is setting revoked_by/revoked_at once. Everything else (reason, who, when) is immutable.
CREATE TRIGGER IF NOT EXISTS suppressions_no_delete
BEFORE DELETE ON suppressions
BEGIN
    SELECT RAISE(ABORT, 'suppressions are never deleted');
END;

CREATE TRIGGER IF NOT EXISTS suppressions_only_revoke
BEFORE UPDATE ON suppressions
WHEN OLD.revoked_at IS NOT NULL
    OR NEW.id IS NOT OLD.id
    OR NEW.finding_id IS NOT OLD.finding_id
    OR NEW.fingerprint IS NOT OLD.fingerprint
    OR NEW.reason IS NOT OLD.reason
    OR NEW.created_by IS NOT OLD.created_by
    OR NEW.created_at IS NOT OLD.created_at
    OR NEW.revoked_by IS NULL
    OR NEW.revoked_at IS NULL
BEGIN
    SELECT RAISE(ABORT, 'a suppression can only be revoked, once');
END;

CREATE TABLE IF NOT EXISTS audit_events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            TEXT NOT NULL,
    actor_id      TEXT,
    actor_role    TEXT,
    action        TEXT NOT NULL,
    target_type   TEXT,
    target_id     TEXT,
    outcome       TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'error')),
    ip            TEXT,
    details_json  TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events(actor_id);

-- The audit log is append-only: the database itself refuses edits and deletes.
CREATE TRIGGER IF NOT EXISTS audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit log is append-only');
END;

-- Rule config changes create a new version row; existing versions are never edited.
CREATE TRIGGER IF NOT EXISTS rule_configs_no_update
BEFORE UPDATE ON rule_configs
BEGIN
    SELECT RAISE(ABORT, 'rule config versions are immutable');
END;
