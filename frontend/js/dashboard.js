// Dashboard: scan history with filters. All roles may view.

import { api, friendlyMessage } from "./api.js";
import { badge, clearMessage, el, formatDate, replace, SEVERITIES, showMessage } from "./dom.js";
import { initPage } from "./nav.js";

function emptyRow(text) {
  return el("tr", {}, el("td", { class: "empty", colspan: "6" }, text));
}

function findingsCell(scan) {
  if (scan.status !== "completed") {
    return el("td", {}, scan.error_code ? el("span", { class: "mono" }, scan.error_code) : "—");
  }
  const summary = scan.summary || {};
  const parts = SEVERITIES.filter((s) => summary[s]).map((s) => [badge(`${summary[s]} ${s}`, s), " "]);
  return el("td", {}, parts.length ? parts : "None");
}

function scanRow(scan) {
  return el(
    "tr",
    {},
    el("td", {}, formatDate(scan.started_at)),
    el("td", { class: "mono" }, scan.original_filename),
    el("td", {}, badge(scan.status)),
    findingsCell(scan),
    el("td", {}, scan.duration_ms != null ? `${scan.duration_ms} ms` : "—"),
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

async function load(rows, message, filters) {
  const params = new URLSearchParams();
  if (filters.status) params.set("status", filters.status);
  if (filters.q) params.set("q", filters.q);
  const query = params.toString();

  replace(rows, emptyRow("Loading…"));
  clearMessage(message);
  try {
    const data = await api.get(`/api/scans${query ? `?${query}` : ""}`);
    const scans = data?.items || [];
    replace(rows, scans.length ? scans.map(scanRow) : emptyRow("No scans yet."));
  } catch (error) {
    replace(rows, emptyRow("Scan history is not available."));
    if (error.code === "NOT_IMPLEMENTED") {
      showMessage(message, "info", "Scan history isn't available yet: the backend endpoint is still being built.");
    } else {
      showMessage(message, "error", friendlyMessage(error), error.code);
    }
  }
}

async function main() {
  const user = await initPage();
  if (!user) {
    return;
  }
  if (user.role !== "viewer") {
    document.getElementById("new-scan").hidden = false;
  }

  const form = document.getElementById("filters");
  const rows = document.getElementById("scan-rows");
  const message = document.getElementById("dashboard-message");

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    load(rows, message, {
      status: form.elements.status.value,
      q: form.elements.q.value.trim(),
    });
  });
  load(rows, message, {});
}

main();
