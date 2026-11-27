// Pure helpers for the admin page (no DOM, so they are unit-tested in Node).
// They mirror the server's validation to give early feedback; the server is the real check.

export const SEVERITIES = ["critical", "high", "medium", "low"];
export const CONFIDENCES = ["low", "medium", "high"];
export const ROLES = ["viewer", "analyst", "admin"];
export const AUDIT_OUTCOMES = ["success", "denied", "error"];
export const AUDIT_ACTIONS = [
  "login.success", "login.failure", "logout", "scan.submit", "scan.rejected", "scan.completed",
  "scan.failed", "finding.suppress", "finding.unsuppress", "report.export", "config.change",
  "user.create", "user.disable", "user.enable", "user.role_change", "user.password_reset",
  "access.denied", "ratelimit.hit",
];

export const USER_STATUS = {
  // `kind` reuses the scan-status badge styles (contrast already checked in tests/test_frontend_css.py)
  active: { label: "Active", kind: "completed" },
  locked: { label: "Locked (wrong passwords)", kind: "neutral" },
  disabled: { label: "Disabled", kind: "failed" },
};

export const ROLE_DESCRIPTIONS = {
  viewer: "Viewer: read-only",
  analyst: "Analyst: upload, suppress, export",
  admin: "Admin: everything, including this page",
};

/**
 * Buttons a user row offers, mirroring the server's rules: no Disable or Change role on your own
 * account (the server refuses both); Enable only when there is something to lift.
 */
export function userActions(user, me) {
  const self = Boolean(me) && user.id === me.id;
  const actions = [];
  if (user.status === "disabled" || user.status === "locked") actions.push("enable");
  if (!self && user.status !== "disabled") actions.push("disable");
  if (!self) actions.push("role");
  actions.push("password");
  return actions;
}

/** Early feedback for a password reset; the server applies the same policy. */
export function validatePasswordReset({ password, confirmPassword }) {
  const errors = validateNewUser({ username: "placeholder", password, confirmPassword, role: "viewer" });
  delete errors.username;
  delete errors.role;
  return errors;
}
export const AUDIT_LIMITS = [25, 50, 100, 200];

// Display names (from docs/contracts.md); the API identifies rules by id only.
export const RULE_NAMES = {
  PY001: "eval / exec / compile on non-literal code",
  PY002: "SQL built from strings passed to execute()",
  PY003: "Shell command injection (shell=True, os.system)",
  PY004: "Unsafe deserialization (pickle, yaml.load, marshal)",
  PY005: "Weak hash (MD5 / SHA-1)",
  PY006: "TLS verification disabled (verify=False)",
  JS001: "eval / new Function / string timers",
  JS002: "HTML injection sink (innerHTML, document.write)",
  JS003: "child_process.exec with built command",
  JS004: "SQL built from strings passed to .query()",
  GEN001: "Hardcoded secret",
};

const RULE_ID = /^[A-Z]{2,4}\d{3}$/;
const USERNAME = /^[A-Za-z0-9_.-]{3,32}$/;
export const PASSWORD_MIN = 12;
export const PASSWORD_MAX_BYTES = 72;
export const NOTE_MIN = 3;
export const NOTE_MAX = 500;

/** Deep copy of {min_confidence, rules} so edits never touch the loaded version. */
export function cloneConfig(config) {
  const rules = {};
  for (const [id, cfg] of Object.entries(config?.rules || {})) {
    rules[id] = { enabled: Boolean(cfg.enabled), severity: cfg.severity };
  }
  return { min_confidence: config?.min_confidence || "low", rules };
}

/** List of human-readable changes between two configs, in rule order. */
export function ruleChanges(before, after) {
  const changes = [];
  if (before.min_confidence !== after.min_confidence) {
    changes.push({ rule: null, field: "min_confidence", from: before.min_confidence, to: after.min_confidence,
      text: `Minimum confidence: ${before.min_confidence} → ${after.min_confidence}` });
  }
  for (const id of Object.keys(after.rules).sort()) {
    const old = before.rules[id] || {};
    const now = after.rules[id];
    if (Boolean(old.enabled) !== Boolean(now.enabled)) {
      changes.push({ rule: id, field: "enabled", from: Boolean(old.enabled), to: now.enabled,
        text: `${id}: ${now.enabled ? "enabled" : "disabled"}` });
    }
    if (old.severity !== now.severity) {
      changes.push({ rule: id, field: "severity", from: old.severity, to: now.severity,
        text: `${id}: severity ${old.severity} → ${now.severity}` });
    }
  }
  return changes;
}

export function validateChangeNote(note) {
  const length = String(note ?? "").trim().length;
  if (length < NOTE_MIN) return `Write a change note of at least ${NOTE_MIN} characters.`;
  if (length > NOTE_MAX) return `Keep the change note to ${NOTE_MAX} characters or fewer.`;
  return "";
}

/** Body for PUT /api/admin/rules (full replacement; the server assigns the version). */
export function rulesUpdateBody(config, note) {
  const rules = {};
  for (const [id, cfg] of Object.entries(config.rules)) {
    if (RULE_ID.test(id) && SEVERITIES.includes(cfg.severity)) {
      rules[id] = { enabled: Boolean(cfg.enabled), severity: cfg.severity };
    }
  }
  const minConfidence = CONFIDENCES.includes(config.min_confidence) ? config.min_confidence : "low";
  return { config: { min_confidence: minConfidence, rules }, change_note: String(note).trim(), confirm: true };
}

/** Query string for GET /api/admin/audit. Unknown values are dropped. */
export function auditQuery(filters = {}) {
  const params = new URLSearchParams();
  const limit = Number(filters.limit);
  params.set("limit", String(AUDIT_LIMITS.includes(limit) ? limit : 50));
  if (AUDIT_ACTIONS.includes(filters.action)) params.set("action", filters.action);
  const actor = String(filters.actor ?? "").trim().slice(0, 64);
  if (actor) params.set("actor", actor);
  if (AUDIT_OUTCOMES.includes(filters.outcome)) params.set("outcome", filters.outcome);
  const before = Number(filters.before_id);
  if (Number.isInteger(before) && before > 0) params.set("before_id", String(before));
  return `?${params.toString()}`;
}

export function auditTarget(event) {
  return [event.target_type, event.target_id].filter(Boolean).join(": ") || "—";
}

export function auditActor(event) {
  const who = event.actor_username || (event.actor_id ? event.actor_id.slice(0, 8) : "system");
  return event.actor_role ? `${who} (${event.actor_role})` : who;
}

/** Pretty JSON for the details cell; "" when there is nothing to show. */
export function detailsText(details) {
  if (!details || (typeof details === "object" && !Object.keys(details).length)) return "";
  return JSON.stringify(details, null, 2);
}

function utf8Length(text) {
  return new TextEncoder().encode(text).length;
}

/** Field -> message for the create-user form; an empty object means valid. */
export function validateNewUser({ username, password, confirmPassword, role }) {
  const errors = {};
  if (!USERNAME.test(String(username ?? ""))) {
    errors.username = "Use 3–32 letters, digits, dots, dashes or underscores.";
  }
  const pw = String(password ?? "");
  if (pw.length < PASSWORD_MIN) {
    errors.password = `Use at least ${PASSWORD_MIN} characters.`;
  } else if (utf8Length(pw) > PASSWORD_MAX_BYTES) {
    errors.password = `Use at most ${PASSWORD_MAX_BYTES} bytes (fewer characters if you use symbols outside ASCII).`;
  }
  if (!errors.password && pw !== String(confirmPassword ?? "")) {
    errors.confirmPassword = "The passwords don't match.";
  }
  if (!ROLES.includes(role)) {
    errors.role = "Choose a role.";
  }
  return errors;
}
