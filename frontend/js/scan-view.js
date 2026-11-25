// Pure helpers for the dashboard and scan pages (no DOM, so they are unit-tested in Node).

import { messageForCode } from "./api.js";

export const SEVERITY_ORDER = ["critical", "high", "medium", "low"];
export const FINDING_FILTERS = ["severity", "confidence", "rule_id", "status"];
const RULE_ID = /^[A-Z]{2,4}\d{3}$/;
const ALLOWED = {
  severity: new Set(SEVERITY_ORDER),
  confidence: new Set(["high", "medium", "low"]),
  status: new Set(["open", "suppressed"]),
};

/** Query string for GET /api/scans/{id}/findings. Unknown or malformed values are dropped. */
export function findingsQuery(filters = {}) {
  const params = new URLSearchParams();
  for (const key of FINDING_FILTERS) {
    const value = String(filters[key] ?? "").trim();
    if (!value) continue;
    if (key === "rule_id" ? !RULE_ID.test(value) : !ALLOWED[key].has(value)) continue;
    params.set(key, value);
  }
  const query = params.toString();
  return query ? `?${query}` : "";
}

/** Query string for GET /api/scans (status + file name search). */
export function scansQuery(filters = {}) {
  const params = new URLSearchParams();
  const status = String(filters.status ?? "");
  if (["queued", "completed", "rejected", "failed"].includes(status)) params.set("status", status);
  const q = String(filters.q ?? "").trim().slice(0, 100);
  if (q) params.set("q", q);
  const query = params.toString();
  return query ? `?${query}` : "";
}

/** Banner for scans that did not complete, with a human explanation of the error code. */
export function scanNotice(scan) {
  if (scan.status === "rejected") {
    return {
      kind: "error",
      title: "Upload rejected",
      text: `${messageForCode(scan.error_code)} Nothing was scanned and the uploaded file was deleted.`,
      code: scan.error_code || "",
    };
  }
  if (scan.status === "failed") {
    return {
      kind: "error",
      title: "Scan failed",
      text: "The scan stopped because of a server error. Try uploading again; if it keeps failing, contact an administrator.",
      code: scan.error_code || "",
    };
  }
  if (scan.status === "queued") {
    return { kind: "info", title: "Scan in progress", text: "This scan has not finished yet. Reload the page in a moment.", code: "" };
  }
  return null;
}

/** Distinct, valid rule ids present in a list of findings, sorted. */
export function ruleOptions(findings) {
  return [...new Set((findings || []).map((f) => f.rule_id))].filter((id) => RULE_ID.test(id)).sort();
}

/** [key, value-as-text] pairs for the evidence table. */
export function evidenceRows(evidence) {
  return Object.entries(evidence || {}).map(([key, value]) => [
    key,
    value !== null && typeof value === "object" ? JSON.stringify(value) : String(value),
  ]);
}

export function findingLocation(finding) {
  return `${finding.file_path}:${finding.line}`;
}

export function openTotal(summary) {
  return SEVERITY_ORDER.reduce((sum, s) => sum + (Number(summary?.[s]) || 0), 0);
}

const SKIP_REASONS = {
  syntax_error: "could not be parsed (syntax error)",
  not_utf8: "is not UTF-8 text",
  binary: "looks like a binary file",
  unparseable: "is too complex to parse",
  unreadable: "could not be read",
  symlink: "is a symbolic link",
  too_large: "is larger than 1 MB, so it was not analysed",
  // Findings of a timed-out file are dropped, so say so: the analyst should review it by hand.
  timeout: "took too long to analyse (over 10 s), so its findings are not shown",
  scan_timeout: "was not analysed because the scan reached its 2-minute limit; review it by hand",
};

/** Human explanation for a skipped file's reason code. */
export function skipReason(reason) {
  const text = String(reason || "");
  if (text.startsWith("rule_error:")) {
    return `rule ${text.slice("rule_error:".length)} failed on this file`;
  }
  return SKIP_REASONS[text] || "was not analysed";
}

export function formatDuration(ms) {
  if (ms === null || ms === undefined || !Number.isFinite(Number(ms))) return "—";
  const value = Number(ms);
  return value < 1000 ? `${value} ms` : `${(value / 1000).toFixed(1)} s`;
}

// --- suppression and export (scan page) ----------------------------------------------------------

export const REASON_MIN = 10;
export const REASON_MAX = 500;

/** Mirrors the server rule (10-500 characters after trimming); the server is the real check. */
export function validateSuppressReason(text) {
  const length = String(text ?? "").trim().length;
  if (length < REASON_MIN) {
    return { ok: false, length, message: `Write at least ${REASON_MIN} characters explaining why (${length} so far).` };
  }
  if (length > REASON_MAX) {
    return { ok: false, length, message: `Keep the reason to ${REASON_MAX} characters or fewer (${length} now).` };
  }
  return { ok: true, length, message: "" };
}

/** Analysts and admins may suppress open findings; only admins may reopen suppressed ones. */
export function canSuppress(role, finding) {
  return (role === "analyst" || role === "admin") && finding?.status === "open";
}

export function canUnsuppress(role, finding) {
  return role === "admin" && finding?.status === "suppressed";
}

export function canExport(role) {
  return role === "analyst" || role === "admin";
}

/** One line for the findings table: "by alice on <date>". */
export function suppressionByline(suppression, formatDate = (d) => d) {
  if (!suppression) return "Suppressed";
  const who = suppression.created_by || "unknown user";
  return `by ${who}${suppression.created_at ? ` on ${formatDate(suppression.created_at)}` : ""}`;
}

export function shorten(text, max = 80) {
  const value = String(text ?? "");
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}

const SAFE_FILENAME = /^[A-Za-z0-9._-]{1,120}$/;

/** File name from a Content-Disposition header, only if it is a plain safe name. */
export function filenameFromDisposition(header, fallback) {
  const match = /filename="?([^";]+)"?/i.exec(String(header ?? ""));
  const name = match ? match[1].trim() : "";
  return SAFE_FILENAME.test(name) && !name.startsWith(".") ? name : fallback;
}

export function reportPath(scanId, format) {
  const fmt = format === "sarif" ? "sarif" : "json";
  return `/api/scans/${encodeURIComponent(scanId)}/report?format=${fmt}`;
}
