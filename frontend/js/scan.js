// Scan detail: summary cards, scan metadata, and findings with expandable evidence.
// Code snippets and messages come from uploaded code, so they are ALWAYS set with textContent.

import { api, friendlyMessage, messageForCode } from "./api.js";
import { badge, el, formatBytes, formatDate, replace, SEVERITIES, showMessage } from "./dom.js";
import { initPage } from "./nav.js";

const ID_PATTERN = /^[A-Za-z0-9-]{1,64}$/;

function statCards(summary) {
  return [
    ...SEVERITIES.map((s) =>
      el("div", { class: "stat" }, el("span", { class: "label" }, s[0].toUpperCase() + s.slice(1)),
        el("span", { class: "value" }, String(summary?.[s] ?? 0))),
    ),
    el("div", { class: "stat" }, el("span", { class: "label" }, "Suppressed"),
      el("span", { class: "value" }, String(summary?.suppressed ?? 0))),
  ];
}

function metaList(scan) {
  const rows = [
    ["File", scan.original_filename],
    ["Status", scan.status],
    ["Started", formatDate(scan.started_at)],
    ["Duration", scan.duration_ms != null ? `${scan.duration_ms} ms` : "—"],
    ["Size", formatBytes(scan.size_bytes)],
    ["Files analysed", String(scan.file_count ?? "")],
    ["SHA-256", scan.sha256],
    ["Rule config version", String(scan.rule_config_version ?? "")],
    ["Engine version", scan.engine_version],
  ];
  return el("dl", { class: "meta" }, rows.map(([k, v]) => [el("dt", {}, k), el("dd", { class: k === "SHA-256" ? "mono" : null }, v ?? "")]));
}

function evidenceList(evidence) {
  const entries = Object.entries(evidence || {});
  if (!entries.length) {
    return el("p", { class: "muted" }, "No evidence recorded.");
  }
  return el(
    "dl",
    { class: "meta" },
    entries.map(([key, value]) => [
      el("dt", {}, key),
      el("dd", { class: "mono" }, typeof value === "object" ? JSON.stringify(value) : String(value)),
    ]),
  );
}

function findingCard(finding) {
  const location = `${finding.file_path}:${finding.line}`;
  return el(
    "details",
    { class: "finding" },
    el(
      "summary",
      {},
      badge(finding.severity),
      el("strong", {}, finding.rule_id),
      el("span", {}, finding.rule_name),
      el("span", { class: "mono" }, location),
      el("span", { class: "muted" }, `confidence: ${finding.confidence}`),
      finding.status === "suppressed" ? badge("suppressed", "neutral") : null,
    ),
    el(
      "div",
      { class: "body" },
      el("pre", { class: "snippet" }, el("code", {}, finding.snippet)),
      el("p", {}, el("strong", {}, "Why: "), finding.message),
      el("p", {}, el("strong", {}, "Fix: "), finding.recommendation),
      el(
        "dl",
        { class: "meta" },
        el("dt", {}, "Location"),
        el("dd", { class: "mono" }, `${location} (column ${finding.column})`),
        el("dt", {}, "CWE"),
        el("dd", {}, finding.cwe),
        el("dt", {}, "Rule version"),
        el("dd", {}, finding.rule_version),
      ),
      el("h3", {}, "Evidence"),
      evidenceList(finding.evidence),
    ),
  );
}

async function loadFindings(scanId, container, filters = {}) {
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(filters)) {
    if (v) params.set(k, v);
  }
  const query = params.toString();
  replace(container, el("p", { class: "muted" }, "Loading findings…"));
  try {
    const data = await api.get(`/api/scans/${encodeURIComponent(scanId)}/findings${query ? `?${query}` : ""}`);
    const findings = data?.items || [];
    replace(container, findings.length ? findings.map(findingCard) : el("p", { class: "muted" }, "No findings match."));
  } catch (error) {
    const text = error.code === "NOT_IMPLEMENTED"
      ? "Findings aren't available yet: the backend endpoint is still being built."
      : friendlyMessage(error);
    showMessage(container, error.code === "NOT_IMPLEMENTED" ? "info" : "error", text, error.code);
  }
}

async function main() {
  const user = await initPage();
  if (!user) {
    return;
  }
  const scanId = new URLSearchParams(window.location.search).get("id") || "";
  const message = document.getElementById("scan-message");
  const findings = document.getElementById("findings");

  if (!ID_PATTERN.test(scanId)) {
    showMessage(message, "error", "No valid scan selected. Open a scan from the dashboard.");
    return;
  }
  if (user.role !== "viewer") {
    document.getElementById("export-actions").hidden = false;
  }

  try {
    const scan = await api.get(`/api/scans/${encodeURIComponent(scanId)}`);
    document.getElementById("scan-title").textContent = `Scan: ${scan.original_filename}`;
    replace(document.getElementById("summary"), statCards(scan.summary));
    const meta = document.getElementById("scan-meta");
    replace(meta, metaList(scan));
    meta.hidden = false;
    if (scan.status === "rejected" || scan.status === "failed") {
      showMessage(message, "error", `This upload was ${scan.status}. ${messageForCode(scan.error_code)}`, scan.error_code || "");
    }
  } catch (error) {
    const text = error.code === "NOT_IMPLEMENTED"
      ? "Scan details aren't available yet: the backend endpoint is still being built."
      : friendlyMessage(error);
    showMessage(message, error.code === "NOT_IMPLEMENTED" ? "info" : "error", text, error.code);
  }

  const form = document.getElementById("finding-filters");
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    loadFindings(scanId, findings, {
      severity: form.elements.severity.value,
      confidence: form.elements.confidence.value,
      status: form.elements.status.value,
    });
  });
  loadFindings(scanId, findings);
}

main();
