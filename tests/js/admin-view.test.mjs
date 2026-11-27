// Tests for frontend/js/admin-view.js (pure helpers for the admin page).
import assert from "node:assert/strict";
import { test } from "node:test";

const view = await import("../../frontend/js/admin-view.js");

const CURRENT = {
  min_confidence: "low",
  rules: {
    PY001: { enabled: true, severity: "critical" },
    PY005: { enabled: true, severity: "medium" },
  },
};

test("cloneConfig is a deep copy", () => {
  const copy = view.cloneConfig(CURRENT);
  copy.rules.PY001.enabled = false;
  assert.equal(CURRENT.rules.PY001.enabled, true);
  assert.deepEqual(view.cloneConfig(null), { min_confidence: "low", rules: {} });
});

test("ruleChanges lists every difference in a readable way", () => {
  const edited = view.cloneConfig(CURRENT);
  assert.deepEqual(view.ruleChanges(CURRENT, edited), []);
  edited.min_confidence = "medium";
  edited.rules.PY005.enabled = false;
  edited.rules.PY001.severity = "high";
  const texts = view.ruleChanges(CURRENT, edited).map((c) => c.text);
  assert.deepEqual(texts, ["Minimum confidence: low → medium", "PY001: severity critical → high", "PY005: disabled"]);
});

test("rulesUpdateBody sends a full, clean replacement with confirm", () => {
  const edited = view.cloneConfig(CURRENT);
  edited.rules["BAD<script>"] = { enabled: true, severity: "high" };
  edited.rules.PY005.severity = "urgent";
  const body = view.rulesUpdateBody(edited, "  Lower noise for the demo  ");
  assert.deepEqual(body, {
    config: { min_confidence: "low", rules: { PY001: { enabled: true, severity: "critical" } } },
    change_note: "Lower noise for the demo",
    confirm: true,
  });
});

test("change note must be 3-500 characters", () => {
  assert.match(view.validateChangeNote(" ab "), /at least 3/);
  assert.equal(view.validateChangeNote("why"), "");
  assert.match(view.validateChangeNote("x".repeat(501)), /500/);
});

test("auditQuery keeps only valid filters", () => {
  assert.equal(view.auditQuery({}), "?limit=50");
  assert.equal(
    view.auditQuery({ action: "report.export", actor: " alice ", outcome: "denied", limit: "100", before_id: 42 }),
    "?limit=100&action=report.export&actor=alice&outcome=denied&before_id=42",
  );
  assert.equal(view.auditQuery({ action: "drop table", outcome: "maybe", limit: 9999, before_id: -1 }), "?limit=50");
  assert.equal(view.auditQuery({ actor: "a&b=c" }), "?limit=50&actor=a%26b%3Dc");
});

test("audit actions match the contract list", () => {
  assert.equal(view.AUDIT_ACTIONS.length, 18);
  assert.ok(view.AUDIT_ACTIONS.includes("report.export"));
  assert.ok(view.AUDIT_ACTIONS.includes("ratelimit.hit"));
  for (const action of ["user.disable", "user.enable", "user.role_change", "user.password_reset"]) {
    assert.ok(view.AUDIT_ACTIONS.includes(action), action);
  }
});

test("userActions mirrors the server's account rules", () => {
  const me = { id: "me" };
  const other = (status) => ({ id: "u1", status });
  assert.deepEqual(view.userActions(other("active"), me), ["disable", "role", "password"]);
  assert.deepEqual(view.userActions(other("locked"), me), ["enable", "disable", "role", "password"]);
  assert.deepEqual(view.userActions(other("disabled"), me), ["enable", "role", "password"]);
  // Your own account: only a password reset (the server refuses disabling or demoting yourself).
  assert.deepEqual(view.userActions({ id: "me", status: "active" }, me), ["password"]);
});

test("every user status has a label and an existing badge style", () => {
  for (const status of ["active", "locked", "disabled"]) {
    assert.ok(view.USER_STATUS[status].label);
    assert.ok(["completed", "neutral", "failed"].includes(view.USER_STATUS[status].kind));
  }
  assert.deepEqual(Object.keys(view.ROLE_DESCRIPTIONS).sort(), [...view.ROLES].sort());
});

test("validatePasswordReset uses the same password policy", () => {
  assert.deepEqual(view.validatePasswordReset({ password: "a-long-password!", confirmPassword: "a-long-password!" }), {});
  assert.ok(view.validatePasswordReset({ password: "short", confirmPassword: "short" }).password);
  assert.ok(view.validatePasswordReset({ password: "a-long-password!", confirmPassword: "different-one!!" }).confirmPassword);
  assert.deepEqual(Object.keys(view.validatePasswordReset({ password: "", confirmPassword: "" })), ["password"]);
});

test("audit actor, target and details formatting", () => {
  assert.equal(view.auditActor({ actor_username: "root", actor_role: "admin" }), "root (admin)");
  assert.equal(view.auditActor({ actor_id: "1234567890abcdef", actor_role: null }), "12345678");
  assert.equal(view.auditActor({}), "system");
  assert.equal(view.auditTarget({ target_type: "scan", target_id: "s1" }), "scan: s1");
  assert.equal(view.auditTarget({}), "—");
  assert.equal(view.detailsText({}), "");
  assert.equal(view.detailsText(null), "");
  assert.equal(view.detailsText({ format: "sarif" }), '{\n  "format": "sarif"\n}');
});

test("validateNewUser mirrors the server policy", () => {
  const good = { username: "new.analyst", password: "a-long-password!", confirmPassword: "a-long-password!", role: "analyst" };
  assert.deepEqual(view.validateNewUser(good), {});
  assert.ok(view.validateNewUser({ ...good, username: "ab" }).username);
  assert.ok(view.validateNewUser({ ...good, username: "bad name" }).username);
  assert.ok(view.validateNewUser({ ...good, password: "short", confirmPassword: "short" }).password);
  assert.ok(view.validateNewUser({ ...good, confirmPassword: "different-password" }).confirmPassword);
  assert.ok(view.validateNewUser({ ...good, role: "root" }).role);
  const emoji = "🔒".repeat(19); // 19 characters but 76 bytes
  assert.match(view.validateNewUser({ ...good, password: emoji, confirmPassword: emoji }).password, /72 bytes/);
});
