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
  assert.equal(view.skipReason("something_new"), "was not analysed");
});
