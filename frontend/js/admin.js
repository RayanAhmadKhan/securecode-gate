// Admin page (admin only; the server enforces this too). Read-only placeholders for now:
// rule config and audit log tables are filled if the API answers; editing comes with the admin API.

import { api, friendlyMessage } from "./api.js";
import { badge, el, formatDate, replace, showMessage } from "./dom.js";
import { initPage } from "./nav.js";

function emptyRow(colspan, text) {
  return el("tr", {}, el("td", { class: "empty", colspan: String(colspan) }, text));
}

function explain(container, error, what) {
  if (error.code === "NOT_IMPLEMENTED") {
    showMessage(container, "info", `${what} isn't available yet: the backend endpoint is still being built.`);
  } else {
    showMessage(container, "error", friendlyMessage(error), error.code);
  }
}

async function loadRules() {
  const rows = document.getElementById("rules-rows");
  const message = document.getElementById("rules-message");
  try {
    const data = await api.get("/api/admin/rules");
    document.getElementById("rules-version").textContent =
      `Version ${data.version} · minimum confidence: ${data.config?.min_confidence ?? "low"} · changed ${formatDate(data.changed_at)} by ${data.changed_by ?? "system"}`;
    const rules = Object.entries(data.config?.rules || {});
    replace(
      rows,
      rules.length
        ? rules.map(([id, cfg]) =>
            el("tr", {}, el("td", { class: "mono" }, id), el("td", {}, cfg.enabled ? "Yes" : "No"), el("td", {}, badge(cfg.severity))),
          )
        : emptyRow(3, "No rules configured."),
    );
  } catch (error) {
    replace(rows, emptyRow(3, "Rule configuration is not available."));
    explain(message, error, "Rule configuration");
  }
}

async function loadAudit() {
  const rows = document.getElementById("audit-rows");
  const message = document.getElementById("audit-message");
  try {
    const data = await api.get("/api/admin/audit?limit=50");
    const events = data?.items || [];
    replace(
      rows,
      events.length
        ? events.map((e) =>
            el(
              "tr",
              {},
              el("td", {}, formatDate(e.ts)),
              el("td", { class: "mono" }, e.action),
              el("td", {}, badge(e.outcome, e.outcome === "success" ? "completed" : "failed")),
              el("td", {}, e.actor_role ?? "—"),
              el("td", { class: "mono" }, [e.target_type, e.target_id].filter(Boolean).join(": ") || "—"),
              el("td", { class: "mono" }, e.ip ?? "—"),
            ),
          )
        : emptyRow(6, "No audit events."),
    );
  } catch (error) {
    replace(rows, emptyRow(6, "Audit log is not available."));
    explain(message, error, "The audit log");
  }
}

async function main() {
  const user = await initPage({ allowedRoles: ["admin"] });
  if (!user) {
    return;
  }
  document.getElementById("user-form").addEventListener("submit", (event) => event.preventDefault());
  await Promise.all([loadRules(), loadAudit()]);
}

main();
