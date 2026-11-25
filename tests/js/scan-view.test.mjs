// Tests for frontend/js/scan-view.js (pure helpers for the dashboard and scan pages).
import assert from "node:assert/strict";
import { test } from "node:test";

const view = await import("../../frontend/js/scan-view.js");

test("findingsQuery keeps only valid filters", () => {
  assert.equal(view.findingsQuery({}), "");
  assert.equal(
    view.findingsQuery({ severity: "high", confidence: "low", rule_id: "PY002", status: "open" }),
    "?severity=high&confidence=low&rule_id=PY002&status=open",
  );
  assert.equal(view.findingsQuery({ severity: "urgent", rule_id: "x' OR 1=1", status: "closed" }), "");
  assert.equal(view.findingsQuery({ rule_id: " JS004 " }), "?rule_id=JS004");
});

test("scansQuery encodes search text and validates status", () => {
  assert.equal(view.scansQuery({ status: "rejected", q: "my app&co" }), "?status=rejected&q=my+app%26co");
  assert.equal(view.scansQuery({ status: "deleted", q: "   " }), "");
  assert.equal(view.scansQuery({ q: "x".repeat(150) }).length, "?q=".length + 100);
});

test("rejected scans explain the error code", () => {
  const notice = view.scanNotice({ status: "rejected", error_code: "ZIP_PATH_TRAVERSAL" });
  assert.equal(notice.kind, "error");
  assert.equal(notice.code, "ZIP_PATH_TRAVERSAL");
  assert.match(notice.text, /unsafe file paths/);
  assert.match(notice.text, /deleted/);
});

test("failed, queued and completed scans", () => {
  assert.equal(view.scanNotice({ status: "failed", error_code: "INTERNAL_ERROR" }).title, "Scan failed");
  assert.equal(view.scanNotice({ status: "queued" }).kind, "info");
  assert.equal(view.scanNotice({ status: "completed" }), null);
});

test("ruleOptions lists distinct valid rule ids", () => {
  const findings = [{ rule_id: "PY002" }, { rule_id: "JS001" }, { rule_id: "PY002" }, { rule_id: "<b>" }];
  assert.deepEqual(view.ruleOptions(findings), ["JS001", "PY002"]);
  assert.deepEqual(view.ruleOptions(undefined), []);
});

test("evidenceRows turns values into text", () => {
  assert.deepEqual(view.evidenceRows({ call: "eval", sql_keywords: true, sensitive_words: ["pwd"], n: 3 }), [
    ["call", "eval"],
    ["sql_keywords", "true"],
    ["sensitive_words", '["pwd"]'],
    ["n", "3"],
  ]);
  assert.deepEqual(view.evidenceRows(null), []);
});

test("totals, locations, durations and skip reasons", () => {
  assert.equal(view.openTotal({ critical: 1, high: 2, medium: 0, low: 3, suppressed: 9 }), 6);
  assert.equal(view.findingLocation({ file_path: "app/a.py", line: 7 }), "app/a.py:7");
  assert.equal(view.formatDuration(812), "812 ms");
  assert.equal(view.formatDuration(2500), "2.5 s");
  assert.equal(view.formatDuration(null), "—");
  assert.equal(view.skipReason("syntax_error"), "could not be parsed (syntax error)");
  assert.equal(view.skipReason("rule_error:JS002"), "rule JS002 failed on this file");
  assert.equal(view.skipReason("too_large"), "is larger than 1 MB, so it was not analysed");
  assert.equal(view.skipReason("timeout"), "took too long to analyse (over 10 s), so its findings are not shown");
  assert.equal(view.skipReason("scan_timeout"),
    "was not analysed because the scan reached its 2-minute limit; review it by hand");
  assert.equal(view.skipReason("something_new"), "was not analysed");
});

// --- suppression and export helpers -------------------------------------------------------------

test("suppress reason must be 10-500 characters after trimming", () => {
  assert.equal(view.validateSuppressReason("").ok, false);
  assert.equal(view.validateSuppressReason("   short   ").ok, false);
  assert.match(view.validateSuppressReason("too short").message, /at least 10/);
  assert.equal(view.validateSuppressReason("  ten chars!  ").ok, true);
  assert.equal(view.validateSuppressReason("x".repeat(500)).ok, true);
  assert.match(view.validateSuppressReason("x".repeat(501)).message, /500 characters or fewer/);
});

test("suppress / reopen / export buttons follow the roles", () => {
  const open = { status: "open" };
  const suppressed = { status: "suppressed" };
  assert.equal(view.canSuppress("analyst", open), true);
  assert.equal(view.canSuppress("admin", open), true);
  assert.equal(view.canSuppress("viewer", open), false);
  assert.equal(view.canSuppress("analyst", suppressed), false);
  assert.equal(view.canUnsuppress("admin", suppressed), true);
  assert.equal(view.canUnsuppress("analyst", suppressed), false);
  assert.equal(view.canUnsuppress("admin", open), false);
  assert.deepEqual(["viewer", "analyst", "admin"].map(view.canExport), [false, true, true]);
});

test("suppression byline says who and when", () => {
  assert.equal(view.suppressionByline({ created_by: "alice", created_at: "2026-11-24" }, (d) => `on-${d}`), "by alice on on-2026-11-24");
  assert.equal(view.suppressionByline({ created_by: null }), "by unknown user");
  assert.equal(view.suppressionByline(null), "Suppressed");
  assert.equal(view.shorten("abcdef", 4), "abc…");
  assert.equal(view.shorten("abc", 4), "abc");
});

test("download file name only comes from a safe Content-Disposition value", () => {
  const ok = 'attachment; filename="securecode-gate-0b6c.sarif"';
  assert.equal(view.filenameFromDisposition(ok, "fallback.json"), "securecode-gate-0b6c.sarif");
  for (const bad of ['attachment; filename="../../evil.exe"', 'attachment; filename=".bashrc"',
    'attachment; filename="a b.json"', "", null, 'attachment; filename="x\\y.json"']) {
    assert.equal(view.filenameFromDisposition(bad, "fallback.json"), "fallback.json", String(bad));
  }
});

test("reportPath encodes the id and only allows json or sarif", () => {
  assert.equal(view.reportPath("abc-1", "sarif"), "/api/scans/abc-1/report?format=sarif");
  assert.equal(view.reportPath("a/b", "xml"), "/api/scans/a%2Fb/report?format=json");
});
