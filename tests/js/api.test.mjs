// Behaviour tests for frontend/js/api.js using Node's built-in test runner and a fake fetch.
// Run: node --test tests/js/   (also run from pytest by tests/test_frontend_js.py)

import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";

const calls = [];
let responses = [];

function jsonResponse(status, body, headers = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Map(Object.entries({ "Content-Type": "application/json", ...headers })),
    json: async () => body,
  };
}

globalThis.fetch = async (path, options) => {
  calls.push({ path, ...options });
  const next = responses.shift();
  if (!next) throw new Error(`unexpected fetch ${path}`);
  if (next === "network-down") throw new TypeError("Failed to fetch");
  return next;
};
// Map has .get(), which is all api.js uses from response.headers.

const lib = await import("../../frontend/js/api.js");
const { api } = lib;

beforeEach(async () => {
  calls.length = 0;
  responses = [jsonResponse(204, null)];
  await lib.logout().catch(() => {}); // reset in-memory session state
  calls.length = 0;
  responses = [];
});

const ME = { user: { id: "u1", username: "ana", role: "analyst" }, csrf_token: "csrf-1" };

test("mock mode is off by default", () => {
  assert.equal(lib.MOCK_MODE, false);
});

test("login stores the CSRF token and POSTs send it", async () => {
  responses = [jsonResponse(200, ME), jsonResponse(201, { id: "s1" })];
  const user = await lib.login("ana", "pw");
  assert.equal(user.role, "analyst");
  assert.equal(calls[0].headers["X-CSRF-Token"], undefined, "login itself needs no CSRF token");
  assert.equal(calls[0].credentials, "same-origin");

  await api.post("/api/scans", {});
  assert.equal(calls[1].headers["X-CSRF-Token"], "csrf-1");
});

test("GET requests do not send the CSRF token", async () => {
  responses = [jsonResponse(200, ME), jsonResponse(200, { items: [] })];
  await lib.login("ana", "pw");
  await api.get("/api/scans");
  assert.equal(calls[1].headers["X-CSRF-Token"], undefined);
});

test("first unsafe request fetches the token from /api/auth/me", async () => {
  responses = [jsonResponse(200, ME), jsonResponse(200, { ok: true })];
  await api.put("/api/admin/rules", {});
  assert.equal(calls[0].path, "/api/auth/me");
  assert.equal(calls[1].headers["X-CSRF-Token"], "csrf-1");
});

test("CSRF_FAILED refreshes the token and retries once", async () => {
  const csrfFailed = jsonResponse(403, { error: { code: "CSRF_FAILED", message: "x" } });
  responses = [
    jsonResponse(200, ME),
    csrfFailed,
    jsonResponse(200, { ...ME, csrf_token: "csrf-2" }),
    jsonResponse(200, { ok: true }),
  ];
  await lib.login("ana", "pw");
  const result = await api.post("/api/findings/f1/suppress", { reason: "test only", confirm: true });
  assert.deepEqual(result, { ok: true });
  assert.equal(calls[3].headers["X-CSRF-Token"], "csrf-2");

  responses = [csrfFailed, jsonResponse(200, ME), csrfFailed];
  await assert.rejects(api.post("/api/scans", {}), { code: "CSRF_FAILED" }); // no endless retry
});

test("errors become ApiError with friendly messages", async () => {
  responses = [jsonResponse(401, { error: { code: "INVALID_CREDENTIALS", message: "server text" } })];
  const error = await lib.login("ana", "bad").catch((e) => e);
  assert.ok(error instanceof lib.ApiError);
  assert.equal(error.code, "INVALID_CREDENTIALS");
  assert.equal(lib.friendlyMessage(error), "Incorrect username or password.");
});

test("a locked account's message is true for a lockout and for an admin disable", async () => {
  responses = [jsonResponse(423, { error: { code: "ACCOUNT_LOCKED", message: "server text" } })];
  const error = await lib.login("ana", "right-password").catch((e) => e);
  assert.equal(error.code, "ACCOUNT_LOCKED");
  assert.equal(lib.friendlyMessage(error), "This account is locked. Try again later, or ask an administrator.");
  assert.doesNotMatch(lib.friendlyMessage(error), /temporarily|failed attempts/);
});

test("rate limit message includes Retry-After", async () => {
  responses = [jsonResponse(429, { error: { code: "RATE_LIMITED", message: "x" } }, { "Retry-After": "42" })];
  const error = await lib.login("ana", "pw").catch((e) => e);
  assert.match(lib.friendlyMessage(error), /42 seconds/);
});

test("server errors without a JSON body map to INTERNAL_ERROR", async () => {
  responses = [{ ok: false, status: 502, headers: new Map([["Content-Type", "text/html"]]), json: async () => ({}) }];
  const error = await api.get("/api/scans").catch((e) => e);
  assert.equal(error.code, "INTERNAL_ERROR");
});

test("network failure maps to NETWORK_ERROR", async () => {
  responses = ["network-down"];
  const error = await api.get("/api/scans").catch((e) => e);
  assert.equal(error.code, "NETWORK_ERROR");
});

test("unknown codes never show raw server text for known codes", () => {
  const error = new lib.ApiError(403, "FORBIDDEN", "internal detail");
  assert.equal(lib.friendlyMessage(error), "You don't have permission to do that.");
  assert.equal(lib.friendlyMessage(new Error("boom")), "Something went wrong on the server. Please try again later.");
});

test("NOT_IMPLEMENTED is reported, not mocked, when MOCK_MODE is off", async () => {
  responses = [jsonResponse(501, { error: { code: "NOT_IMPLEMENTED", message: "x" } })];
  await assert.rejects(api.get("/api/scans"), { code: "NOT_IMPLEMENTED" });
});

// --- download() (report export) ----------------------------------------------------------------

test("download returns the blob and Content-Disposition, sends the cookie, no CSRF on GET", async () => {
  responses = [{
    ok: true,
    status: 200,
    headers: new Map(Object.entries({ "Content-Type": "application/sarif+json", "Content-Disposition": 'attachment; filename="r.sarif"' })),
    blob: async () => "BLOB",
  }];
  const { blob, disposition } = await lib.download("/api/scans/s1/report?format=sarif");
  assert.equal(blob, "BLOB");
  assert.equal(disposition, 'attachment; filename="r.sarif"');
  assert.equal(calls[0].credentials, "same-origin");
  assert.equal(calls[0].method, "GET");
  assert.equal(calls[0].headers, undefined);
});

test("download turns API errors into ApiError with the stable code", async () => {
  responses = [jsonResponse(403, { error: { code: "FORBIDDEN", message: "Forbidden." } })];
  await assert.rejects(lib.download("/api/scans/s1/report"), (error) => {
    assert.ok(error instanceof lib.ApiError);
    assert.equal(error.code, "FORBIDDEN");
    assert.equal(lib.friendlyMessage(error), "You don't have permission to do that.");
    return true;
  });
  responses = ["network-down"];
  await assert.rejects(lib.download("/api/x"), (error) => error.code === "NETWORK_ERROR");
});

test("detailedMessage shows the server's text only for validation errors", () => {
  const validation = new lib.ApiError(422, "VALIDATION_ERROR", "That username is already taken.");
  assert.equal(lib.detailedMessage(validation), "That username is already taken.");
  const forbidden = new lib.ApiError(403, "FORBIDDEN", "internal detail");
  assert.equal(lib.detailedMessage(forbidden), "You don't have permission to do that.");
  assert.equal(lib.detailedMessage(new Error("boom")), lib.friendlyMessage(new Error("boom")));
});
