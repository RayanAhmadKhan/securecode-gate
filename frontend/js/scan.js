// Scan detail: summary cards, scan information, files not analysed, and a findings table with
// filters and expandable details. Snippets, file names and messages come from uploaded code, so
// they are ALWAYS set with textContent (via el()), never parsed as HTML.

import { api, friendlyMessage } from "./api.js";
import { badge, clearMessage, el, formatBytes, formatDate, replace, showMessage } from "./dom.js";
import { initPage } from "./nav.js";
import {
  evidenceRows,
  findingLocation,
  findingsQuery,
  formatDuration,
  ruleOptions,
  scanNotice,
  SEVERITY_ORDER,
  skipReason,
} from "./scan-view.js";

const ID_PATTERN = /^[A-Za-z0-9-]{1,64}$/;
const COLUMNS = 6;

function capitalise(text) {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function statCards(summary) {
  return [
    ...SEVERITY_ORDER.map((s) =>
      el("div", { class: `stat stat-${s}` },
        el("span", { class: "label" }, capitalise(s)),
        el("span", { class: "value" }, String(summary?.[s] ?? 0))),
    ),
    el("div", { class: "stat" },
      el("span", { class: "label" }, "Suppressed"),
      el("span", { class: "value" }, String(summary?.suppressed ?? 0))),
  ];
}

function metaList(scan) {
  const rows = [
    ["File", scan.original_filename, "mono"],
    ["Status", scan.status],
    ["Started", formatDate(scan.started_at)],
    ["Duration", formatDuration(scan.duration_ms)],
    ["Size", formatBytes(scan.size_bytes)],
    ["Files analysed", String(scan.file_count ?? 0)],
    ["Other files (ignored)", String(scan.files_ignored ?? 0)],
    ["SHA-256", scan.sha256 || "—", "mono"],
    ["Rule config version", scan.rule_config_version ?? "—"],
    ["Engine version", scan.engine_version],
  ];
  return el(
    "dl",
    { class: "meta" },
    rows.map(([label, value, cls]) => [el("dt", {}, label), el("dd", { class: cls || null }, String(value ?? ""))]),
  );
}

function noticeBox(notice) {
  return el(
    "div",
    { class: `alert alert-${notice.kind}`, role: notice.kind === "error" ? "alert" : "status" },
    el("strong", {}, `${notice.title}. `),
    notice.text,
    notice.code ? el("span", { class: "code" }, `Code: ${notice.code}`) : null,
  );
}

function detailPanel(finding, scan) {
  return el(
    "div",
    { class: "finding-detail" },
    el("pre", { class: "snippet" }, el("code", {}, finding.snippet)),
    el("p", {}, el("strong", {}, "Why: "), finding.message),
    el("p", {}, el("strong", {}, "How to fix: "), finding.recommendation),
    el(
      "dl",
      { class: "meta" },
      el("dt", {}, "Location"),
      el("dd", { class: "mono" }, `${findingLocation(finding)} (column ${finding.column})`),
      el("dt", {}, "Rule"),
      el("dd", {}, `${finding.rule_id} · ${finding.rule_name} · version ${finding.rule_version}`),
      el("dt", {}, "CWE"),
      el("dd", {}, finding.cwe),
      el("dt", {}, "Severity / confidence"),
      el("dd", {}, `${finding.severity} / ${finding.confidence}`),
      el("dt", {}, "Rule config version"),
      el("dd", {}, String(scan.rule_config_version ?? "—")),
      el("dt", {}, "Fingerprint"),
      el("dd", { class: "mono" }, finding.fingerprint),
    ),
    el("h3", {}, "Evidence"),
    evidenceTable(finding.evidence),
    finding.suppression
      ? el(
          "p",
          { class: "muted" },
          `Suppressed by ${finding.suppression.created_by} on ${formatDate(finding.suppression.created_at)}: `,
          finding.suppression.reason,
        )
      : null,
  );
}

function evidenceTable(evidence) {
  const rows = evidenceRows(evidence);
  if (!rows.length) {
    return el("p", { class: "muted" }, "No evidence recorded.");
  }
  return el(
    "table",
    { class: "evidence-table" },
    el("caption", { class: "visually-hidden" }, "Evidence used for scoring"),
    el("tbody", {}, rows.map(([key, value]) => el("tr", {}, el("th", { scope: "row" }, key), el("td", { class: "mono" }, value)))),
  );
}

function findingRows(finding, scan, index) {
  const detailId = `finding-detail-${index}`;
  const toggle = el("button", {
    type: "button",
    class: "btn btn-secondary btn-small",
    "aria-expanded": "false",
    "aria-controls": detailId,
  }, "Details");
  const detailRow = el(
    "tr",
    { id: detailId, class: "detail-row", hidden: true },
    el("td", { colspan: String(COLUMNS) }, detailPanel(finding, scan)),
  );
  toggle.addEventListener("click", () => {
    const open = toggle.getAttribute("aria-expanded") === "true";
    toggle.setAttribute("aria-expanded", String(!open));
    toggle.textContent = open ? "Details" : "Hide";
    detailRow.hidden = open;
  });
  const summaryRow = el(
    "tr",
    { class: finding.status === "suppressed" ? "is-suppressed" : null },
    el("td", {}, badge(finding.severity)),
    el("td", {}, el("strong", {}, finding.rule_id), el("span", { class: "subtle" }, finding.rule_name)),
    el("td", { class: "mono" }, findingLocation(finding)),
    el("td", {}, finding.confidence),
    el("td", {}, finding.status === "suppressed" ? badge("suppressed", "neutral") : "open"),
    el("td", {}, toggle),
  );
  return [summaryRow, detailRow];
}

async function loadFindings(scan, filters, elements) {
  const { rows, count, message } = elements;
  replace(rows, el("tr", {}, el("td", { class: "empty", colspan: String(COLUMNS) }, "Loading findings…")));
  clearMessage(message);
  count.textContent = "";
  try {
    const data = await api.get(`/api/scans/${encodeURIComponent(scan.id)}/findings${findingsQuery(filters)}`);
    const findings = data?.items || [];
    const filtered = Object.values(filters).some(Boolean);
    replace(
      rows,
      findings.length
        ? findings.map((f, i) => findingRows(f, scan, i))
        : el("tr", {}, el("td", { class: "empty", colspan: String(COLUMNS) },
            filtered ? "No findings match these filters." : "No findings: nothing insecure was detected.")),
    );
    count.textContent = `${findings.length} finding${findings.length === 1 ? "" : "s"}${filtered ? " match" : ""}`;
    return findings;
  } catch (error) {
    replace(rows, el("tr", {}, el("td", { class: "empty", colspan: String(COLUMNS) }, "Findings are not available.")));
    showMessage(message, "error", friendlyMessage(error), error.code);
    return [];
  }
}

function fillRuleFilter(select, findings) {
  for (const ruleId of ruleOptions(findings)) {
    select.append(el("option", { value: ruleId }, ruleId));
  }
}

function showSkipped(scan) {
  const skipped = scan.skipped_files || [];
  if (!skipped.length) return;
  replace(
    document.getElementById("skipped-list"),
    skipped.map((s) => el("li", {}, el("span", { class: "mono" }, s.path), ` ${skipReason(s.reason)}.`)),
  );
  document.getElementById("skipped-section").hidden = false;
}

async function main() {
  const user = await initPage();
  if (!user) {
    return;
  }
  const scanId = new URLSearchParams(window.location.search).get("id") || "";
  const message = document.getElementById("scan-message");
  if (!ID_PATTERN.test(scanId)) {
    showMessage(message, "error", "No valid scan selected. Open a scan from the scan history.");
    return;
  }

  let scan;
  try {
    scan = await api.get(`/api/scans/${encodeURIComponent(scanId)}`);
  } catch (error) {
    showMessage(message, "error", friendlyMessage(error), error.code);
    return;
  }

  document.getElementById("scan-title").textContent = `Scan: ${scan.original_filename}`;
  document.title = `${scan.original_filename} · SecureCode Gate`;
  const meta = document.getElementById("scan-meta");
  replace(meta, metaList(scan));
  meta.hidden = false;

  const notice = scanNotice(scan);
  if (notice) {
    replace(message, noticeBox(notice));
  }
  if (scan.status !== "completed") {
    return; // rejected/failed/queued scans have no findings to show
  }

  replace(document.getElementById("summary"), statCards(scan.summary));
  document.getElementById("summary-section").hidden = false;
  showSkipped(scan);
  if (user.role !== "viewer") {
    document.getElementById("export-actions").hidden = false;
  }

  const section = document.getElementById("findings-section");
  section.hidden = false;
  const form = document.getElementById("finding-filters");
  const elements = {
    rows: document.getElementById("finding-rows"),
    count: document.getElementById("findings-count"),
    message: document.getElementById("findings-message"),
  };
  const current = () => ({
    severity: form.elements.severity.value,
    confidence: form.elements.confidence.value,
    rule_id: form.elements.rule_id.value,
    status: form.elements.status.value,
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    loadFindings(scan, current(), elements);
  });
  form.addEventListener("reset", () => {
    setTimeout(() => loadFindings(scan, {}, elements), 0); // fields are cleared after this handler
  });

  const all = await loadFindings(scan, {}, elements);
  fillRuleFilter(form.elements.rule_id, all);
}

main();
