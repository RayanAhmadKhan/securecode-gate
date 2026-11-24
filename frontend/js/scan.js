// Scan detail: summary cards, scan information, files not analysed, a findings table with
// filters and expandable details, the suppress / reopen workflow and report export.
// Snippets, file names, messages and suppression reasons come from users or uploaded code, so
// they are ALWAYS set with textContent (via el()), never parsed as HTML.
// Buttons are shown by role for convenience only; the server enforces every permission.

import { api, download, friendlyMessage } from "./api.js";
import { checkboxField, confirmDialog, textAreaField } from "./dialog.js";
import { badge, clearMessage, el, formatBytes, formatDate, replace, showMessage } from "./dom.js";
import { initPage } from "./nav.js";
import {
  canExport,
  canSuppress,
  canUnsuppress,
  evidenceRows,
  filenameFromDisposition,
  findingLocation,
  findingsQuery,
  formatDuration,
  REASON_MAX,
  reportPath,
  ruleOptions,
  scanNotice,
  SEVERITY_ORDER,
  shorten,
  skipReason,
  suppressionByline,
  validateSuppressReason,
} from "./scan-view.js";

const ID_PATTERN = /^[A-Za-z0-9-]{1,64}$/;
const COLUMNS = 6;

// Page state shared by the handlers below.
const page = { scan: null, user: null, filters: {}, elements: null };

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

// --- suppress / reopen -----------------------------------------------------------------------------

function findingLabel(finding) {
  return `${finding.rule_id} at ${findingLocation(finding)}`;
}

async function openSuppressDialog(finding, opener) {
  const reason = textAreaField({
    id: "suppress-reason",
    label: "Reason (required)",
    hint: "Explain why this is safe or an accepted risk, e.g. \"test-only code, never deployed\". 10–500 characters.",
    max: REASON_MAX,
  });
  const confirmBox = checkboxField({
    id: "suppress-confirm",
    label: "I confirm this finding is a false positive or an accepted risk. The suppression also applies to the same code in later scans and is recorded in the audit log.",
  });
  const reasonError = el("p", { id: "suppress-reason-error", class: "field-error", "aria-live": "polite" });
  reason.input.setAttribute("aria-describedby", `${reason.input.getAttribute("aria-describedby")} suppress-reason-error`);
  reason.input.addEventListener("blur", () => {
    const check = validateSuppressReason(reason.input.value);
    const show = Boolean(reason.input.value) && !check.ok;
    reasonError.textContent = show ? check.message : "";
    reason.input.setAttribute("aria-invalid", String(show));
  });

  const result = await confirmDialog({
    title: "Suppress finding",
    body: [
      el("p", {}, "You are suppressing ", el("strong", { class: "mono" }, findingLabel(finding)), "."),
      el("pre", { class: "snippet" }, el("code", {}, finding.snippet)),
      reason.field,
      reasonError,
      confirmBox.field,
    ],
    confirmLabel: "Suppress finding",
    returnFocus: opener,
    isValid: () => validateSuppressReason(reason.input.value).ok && confirmBox.input.checked,
    onConfirm: () =>
      api.post(`/api/findings/${encodeURIComponent(finding.id)}/suppress`, {
        reason: reason.input.value.trim(),
        confirm: true,
      }),
  });
  if (result) {
    await refresh(`Suppressed ${findingLabel(finding)}.`);
  }
}

async function openUnsuppressDialog(finding, opener) {
  const confirmBox = checkboxField({
    id: "unsuppress-confirm",
    label: "Reopen this finding here and in every scan with the same code. The suppression stays in the history.",
  });
  const s = finding.suppression || {};
  const result = await confirmDialog({
    title: "Reopen suppressed finding",
    body: [
      el("p", {}, "Reopen ", el("strong", { class: "mono" }, findingLabel(finding)), "?"),
      el("dl", { class: "meta" },
        el("dt", {}, "Suppressed by"), el("dd", {}, s.created_by || "—"),
        el("dt", {}, "When"), el("dd", {}, formatDate(s.created_at) || "—"),
        el("dt", {}, "Reason"), el("dd", {}, s.reason || "—")),
      confirmBox.field,
    ],
    confirmLabel: "Reopen finding",
    returnFocus: opener,
    danger: true,
    isValid: () => confirmBox.input.checked,
    onConfirm: () => api.post(`/api/findings/${encodeURIComponent(finding.id)}/unsuppress`, { confirm: true }),
  });
  if (result) {
    await refresh(`Reopened ${findingLabel(finding)}.`);
  }
}

function findingActions(finding) {
  const role = page.user?.role;
  if (canSuppress(role, finding)) {
    return el("p", { class: "button-row" },
      el("button", { type: "button", class: "btn btn-secondary btn-small", onclick: (event) => openSuppressDialog(finding, event.currentTarget) },
        "Suppress…"));
  }
  if (canUnsuppress(role, finding)) {
    return el("p", { class: "button-row" },
      el("button", { type: "button", class: "btn btn-secondary btn-small", onclick: (event) => openUnsuppressDialog(finding, event.currentTarget) },
        "Reopen…"));
  }
  return null;
}

// --- findings table ---------------------------------------------------------------------------------

function detailPanel(finding, scan) {
  return el(
    "div",
    { class: "finding-detail" },
    finding.suppression
      ? el(
          "div",
          { class: "alert alert-info" },
          el("strong", {}, `Suppressed ${suppressionByline(finding.suppression, formatDate)}. `),
          "Reason: ",
          finding.suppression.reason,
        )
      : null,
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
    findingActions(finding),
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

function statusCell(finding) {
  if (finding.status !== "suppressed") {
    return el("td", {}, "open");
  }
  const s = finding.suppression;
  return el(
    "td",
    {},
    badge("suppressed", "neutral"),
    el("span", { class: "subtle" }, suppressionByline(s, formatDate)),
    s?.reason ? el("span", { class: "subtle", title: s.reason }, `“${shorten(s.reason, 60)}”`) : null,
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
    statusCell(finding),
    el("td", {}, toggle),
  );
  return [summaryRow, detailRow];
}

async function loadFindings() {
  const { scan, filters } = page;
  const { rows, count, message } = page.elements;
  replace(rows, el("tr", {}, el("td", { class: "empty", colspan: String(COLUMNS) }, "Loading findings…")));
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

/** After a suppress/reopen: reload the summary and the findings (keeping filters), then announce it. */
async function refresh(successText) {
  const message = page.elements.message;
  clearMessage(message);
  try {
    page.scan = await api.get(`/api/scans/${encodeURIComponent(page.scan.id)}`);
    replace(document.getElementById("summary"), statCards(page.scan.summary));
  } catch {
    // the findings reload below shows any error
  }
  await loadFindings();
  if (successText && !message.childElementCount) {
    showMessage(message, "success", successText);
  }
}

// --- export -------------------------------------------------------------------------------------------

function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = el("a", { download: filename, class: "visually-hidden" }, "download");
  link.href = url; // a blob: URL we created ourselves (el() only allows relative/http(s) links)
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

async function exportReport(button) {
  const format = button.dataset.format === "sarif" ? "sarif" : "json";
  const message = document.getElementById("export-message");
  clearMessage(message);
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  try {
    const { blob, disposition } = await download(reportPath(page.scan.id, format));
    saveBlob(blob, filenameFromDisposition(disposition, `securecode-gate-report.${format}`));
    showMessage(message, "success", `${format.toUpperCase()} report downloaded.`);
  } catch (error) {
    showMessage(message, "error", friendlyMessage(error), error.code);
  } finally {
    button.disabled = false;
    button.removeAttribute("aria-busy");
  }
}

// --- page -----------------------------------------------------------------------------------------------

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
  page.user = user;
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
  page.scan = scan;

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
    return; // rejected/failed/queued scans have no findings and no report
  }

  replace(document.getElementById("summary"), statCards(scan.summary));
  document.getElementById("summary-section").hidden = false;
  showSkipped(scan);
  if (canExport(user.role)) {
    document.getElementById("export-actions").hidden = false;
    for (const button of document.querySelectorAll("#export-actions button")) {
      button.addEventListener("click", () => exportReport(button));
    }
  }

  document.getElementById("findings-section").hidden = false;
  const form = document.getElementById("finding-filters");
  page.elements = {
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
    page.filters = current();
    clearMessage(page.elements.message);
    loadFindings();
  });
  form.addEventListener("reset", () => {
    page.filters = {};
    clearMessage(page.elements.message);
    setTimeout(loadFindings, 0); // fields are cleared after this handler
  });

  const all = await loadFindings();
  fillRuleFilter(form.elements.rule_id, all);
}

main();
