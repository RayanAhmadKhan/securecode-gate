// Dashboard: scan history with status/search filters, status badges and severity counts.
// All roles may view; viewers see a note that they are read-only.

import { api, friendlyMessage } from "./api.js";
import { badge, clearMessage, el, formatDate, replace, showMessage } from "./dom.js";
import { initPage } from "./nav.js";
import { formatDuration, scansQuery, SEVERITY_ORDER } from "./scan-view.js";

const COLUMNS = 9;

function emptyRow(text) {
  return el("tr", {}, el("td", { class: "empty", colspan: String(COLUMNS) }, text));
}

function severityCells(scan) {
  if (scan.status !== "completed") {
    return SEVERITY_ORDER.map(() => el("td", { class: "num muted" }, "—"));
  }
  return SEVERITY_ORDER.map((s) => {
    const count = Number(scan.summary?.[s]) || 0;
    return el("td", { class: "num" }, count ? badge(String(count), s) : el("span", { class: "muted" }, "0"));
  });
}

function statusCell(scan) {
  return el(
    "td",
    {},
    badge(scan.status),
    scan.error_code ? el("span", { class: "code-under" }, scan.error_code) : null,
  );
}

function scanRow(scan) {
  return el(
    "tr",
    {},
    el("td", { class: "nowrap" }, formatDate(scan.started_at)),
    el("td", { class: "mono" }, scan.original_filename),
    statusCell(scan),
    severityCells(scan),
    el("td", { class: "num nowrap" }, formatDuration(scan.duration_ms)),
    el(
      "td",
      {},
      el(
        "a",
        { href: `scan.html?id=${encodeURIComponent(scan.id)}` },
        "Details",
        el("span", { class: "visually-hidden" }, ` for ${scan.original_filename}`),
      ),
    ),
  );
}

async function load(rows, message, count, filters) {
  replace(rows, emptyRow("Loading…"));
  clearMessage(message);
  count.textContent = "";
  try {
    const data = await api.get(`/api/scans${scansQuery(filters)}`);
    const scans = data?.items || [];
    const filtered = Boolean(filters.status || filters.q);
    replace(rows, scans.length ? scans.map(scanRow) : emptyRow(filtered ? "No scans match these filters." : "No scans yet."));
    count.textContent = `${scans.length} scan${scans.length === 1 ? "" : "s"}${filtered ? " match" : ""}`;
  } catch (error) {
    replace(rows, emptyRow("Scan history is not available."));
    showMessage(message, "error", friendlyMessage(error), error.code);
  }
}

async function main() {
  const user = await initPage();
  if (!user) {
    return;
  }
  if (user.role === "viewer") {
    showMessage(
      document.getElementById("role-note"),
      "info",
      "You have read-only access: you can browse scans and findings. Uploading and suppressing findings need an analyst or admin account.",
    );
  } else {
    document.getElementById("new-scan").hidden = false;
  }

  const form = document.getElementById("filters");
  const rows = document.getElementById("scan-rows");
  const message = document.getElementById("dashboard-message");
  const count = document.getElementById("result-count");
  const current = () => ({ status: form.elements.status.value, q: form.elements.q.value });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    load(rows, message, count, current());
  });
  form.addEventListener("reset", () => {
    // The browser clears the fields after this handler, so reload on the next tick.
    setTimeout(() => load(rows, message, count, {}), 0);
  });
  load(rows, message, count, {});
}

main();
