// Admin page: rule config editor, audit log with filters, and user creation.
// Admin only: initPage() hides the page for other roles, and the server enforces it on every
// /api/admin call anyway. All API data is shown with textContent (via el()).

import { api, detailedMessage, friendlyMessage } from "./api.js";
import {
  AUDIT_ACTIONS,
  auditActor,
  auditQuery,
  auditTarget,
  cloneConfig,
  detailsText,
  RULE_NAMES,
  ruleChanges,
  rulesUpdateBody,
  SEVERITIES,
  validateChangeNote,
  validateNewUser,
} from "./admin-view.js";
import { checkboxField, confirmDialog } from "./dialog.js";
import { badge, clearMessage, el, formatDate, replace, showMessage } from "./dom.js";
import { initPage } from "./nav.js";

const AUDIT_COLUMNS = 7;

function emptyRow(colspan, text) {
  return el("tr", {}, el("td", { class: "empty", colspan: String(colspan) }, text));
}

// --- rule configuration ------------------------------------------------------------------------------

const rules = { loaded: null, edited: null, version: null };

function ruleRow(id) {
  const cfg = rules.edited.rules[id];
  const original = rules.loaded.rules[id] || {};
  const changed = original.enabled !== cfg.enabled || original.severity !== cfg.severity;
  const enabledId = `rule-enabled-${id}`;
  const severityId = `rule-severity-${id}`;
  const enabled = el("input", { id: enabledId, type: "checkbox", checked: cfg.enabled });
  enabled.addEventListener("change", () => {
    cfg.enabled = enabled.checked;
    renderRules();
    document.getElementById(enabledId)?.focus();
  });
  const severity = el(
    "select",
    { id: severityId },
    SEVERITIES.map((s) => el("option", { value: s, selected: s === cfg.severity }, s)),
  );
  severity.addEventListener("change", () => {
    cfg.severity = severity.value;
    renderRules();
    document.getElementById(severityId)?.focus();
  });
  return el(
    "tr",
    { class: [changed ? "is-changed" : null, cfg.enabled ? null : "is-disabled"].filter(Boolean).join(" ") || null },
    el("th", { scope: "row" }, el("span", { class: "mono" }, id), el("span", { class: "subtle" }, RULE_NAMES[id] || "")),
    el("td", {}, el("label", { for: enabledId, class: "visually-hidden" }, `Enable ${id}`), enabled),
    el("td", {}, el("label", { for: severityId, class: "visually-hidden" }, `Severity for ${id}`), severity),
  );
}

function renderRules() {
  const ids = Object.keys(rules.edited.rules).sort();
  replace(document.getElementById("rules-rows"), ids.length ? ids.map(ruleRow) : emptyRow(3, "No rules configured."));
  const changes = ruleChanges(rules.loaded, rules.edited);
  document.getElementById("rules-pending").textContent = changes.length
    ? `${changes.length} unsaved change${changes.length === 1 ? "" : "s"}: ${changes.map((c) => c.text).join("; ")}.`
    : "No unsaved changes.";
  document.getElementById("rules-save").disabled = !changes.length;
  document.getElementById("rules-discard").disabled = !changes.length;
}

async function loadRules() {
  const message = document.getElementById("rules-message");
  const form = document.getElementById("rules-form");
  try {
    const data = await api.get("/api/admin/rules");
    rules.version = data.version;
    rules.loaded = cloneConfig(data.config);
    rules.edited = cloneConfig(data.config);
    const by = data.changed_by ?? "system";
    const note = data.change_note ? ` · “${data.change_note}”` : "";
    document.getElementById("rules-version").textContent =
      `Current version ${data.version} · changed ${formatDate(data.changed_at)} by ${by}${note}`;
    form.elements.min_confidence.value = rules.edited.min_confidence;
    renderRules();
    form.hidden = false;
  } catch (error) {
    form.hidden = true;
    showMessage(message, "error", friendlyMessage(error), error.code);
  }
}

async function saveRules(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const message = document.getElementById("rules-message");
  const noteInput = form.elements.change_note;
  const noteError = document.getElementById("change-note-error");
  const changes = ruleChanges(rules.loaded, rules.edited);
  if (!changes.length) return;
  const problem = validateChangeNote(noteInput.value);
  noteError.textContent = problem;
  noteInput.setAttribute("aria-invalid", String(Boolean(problem)));
  if (problem) {
    noteInput.focus();
    return;
  }

  const ack = checkboxField({
    id: "rules-confirm",
    label: `I understand that new scans will use the new version (${rules.version + 1}); existing scans are unchanged.`,
  });
  const body = rulesUpdateBody(rules.edited, noteInput.value);
  const saved = await confirmDialog({
    title: "Save rule configuration",
    body: [
      el("p", {}, `These changes will be saved as version ${rules.version + 1}:`),
      el("ul", { class: "plain-list" }, changes.map((c) => el("li", {}, c.text))),
      el("p", {}, el("strong", {}, "Change note: "), body.change_note),
      ack.field,
    ],
    confirmLabel: "Save new version",
    returnFocus: document.getElementById("rules-save"),
    isValid: () => ack.input.checked,
    onConfirm: () => api.put("/api/admin/rules", body),
  });
  if (!saved) return;
  noteInput.value = "";
  await loadRules();
  showMessage(message, "success", `Saved. Rule configuration is now version ${saved.version}.`);
  loadAudit();
}

function setUpRulesForm() {
  const form = document.getElementById("rules-form");
  form.elements.min_confidence.addEventListener("change", (event) => {
    rules.edited.min_confidence = event.target.value;
    renderRules();
  });
  document.getElementById("rules-discard").addEventListener("click", () => {
    rules.edited = cloneConfig(rules.loaded);
    form.elements.min_confidence.value = rules.edited.min_confidence;
    clearMessage(document.getElementById("rules-message"));
    renderRules();
  });
  form.addEventListener("submit", saveRules);
}

// --- audit log ----------------------------------------------------------------------------------------

const audit = { filters: {}, nextBefore: null, shown: 0, request: 0 };

function auditRow(e) {
  const text = detailsText(e.details);
  return el(
    "tr",
    {},
    el("td", { class: "nowrap" }, formatDate(e.ts)),
    el("td", { class: "mono" }, e.action),
    el("td", {}, badge(e.outcome, e.outcome === "success" ? "completed" : "failed")),
    el("td", {}, auditActor(e)),
    el("td", { class: "mono" }, auditTarget(e)),
    el("td", { class: "mono" }, e.ip ?? "—"),
    el("td", {}, text
      ? el("details", { class: "audit-details" }, el("summary", {}, "Show"), el("pre", { class: "mono" }, text))
      : "—"),
  );
}

async function loadAudit({ append = false } = {}) {
  const rows = document.getElementById("audit-rows");
  const message = document.getElementById("audit-message");
  const more = document.getElementById("audit-more");
  const count = document.getElementById("audit-count");
  // Only the newest request may update the table: a slow unfiltered reload (e.g. after saving
  // rules) must not overwrite the results of a filter applied after it.
  audit.request += 1;
  const ticket = audit.request;
  clearMessage(message);
  if (!append) {
    audit.shown = 0;
    replace(rows, emptyRow(AUDIT_COLUMNS, "Loading…"));
  }
  more.disabled = true;
  try {
    const query = auditQuery({ ...audit.filters, before_id: append ? audit.nextBefore : null });
    const data = await api.get(`/api/admin/audit${query}`);
    if (ticket !== audit.request) return;
    const events = data?.items || [];
    if (append) {
      rows.append(...events.map(auditRow));
    } else {
      replace(rows, events.length ? events.map(auditRow) : emptyRow(AUDIT_COLUMNS, "No audit events match."));
    }
    audit.shown += events.length;
    audit.nextBefore = data?.next_before_id ?? null;
    more.hidden = !audit.nextBefore;
    count.textContent = `Showing ${audit.shown} event${audit.shown === 1 ? "" : "s"}, newest first.`;
  } catch (error) {
    if (ticket !== audit.request) return;
    if (!append) replace(rows, emptyRow(AUDIT_COLUMNS, "The audit log is not available."));
    showMessage(message, "error", friendlyMessage(error), error.code);
  } finally {
    if (ticket === audit.request) more.disabled = false;
  }
}

function setUpAuditFilters() {
  const form = document.getElementById("audit-filters");
  for (const action of AUDIT_ACTIONS) {
    form.elements.action.append(el("option", { value: action }, action));
  }
  const current = () => ({
    action: form.elements.action.value,
    actor: form.elements.actor.value,
    outcome: form.elements.outcome.value,
    limit: form.elements.limit.value,
  });
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    audit.filters = current();
    loadAudit();
  });
  form.addEventListener("reset", () => {
    setTimeout(() => {
      audit.filters = current();
      loadAudit();
    }, 0); // fields are cleared after this handler
  });
  document.getElementById("audit-more").addEventListener("click", () => loadAudit({ append: true }));
}

// --- create user ----------------------------------------------------------------------------------------

const USER_FIELDS = { username: "new-username", password: "new-password", confirmPassword: "new-password-confirm", role: "new-role" };

function showUserErrors(errors) {
  let first = null;
  for (const [field, id] of Object.entries(USER_FIELDS)) {
    const input = document.getElementById(id);
    const text = errors[field] || "";
    document.getElementById(`${id}-error`).textContent = text;
    input.setAttribute("aria-invalid", String(Boolean(text)));
    if (text && !first) first = input;
  }
  return first;
}

function setUpUserForm() {
  const form = document.getElementById("user-form");
  const message = document.getElementById("user-message");
  const submit = document.getElementById("user-submit");
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearMessage(message);
    const values = {
      username: form.elements.username.value.trim(),
      password: form.elements.password.value,
      confirmPassword: form.elements.confirmPassword.value,
      role: form.elements.role.value,
    };
    const invalid = showUserErrors(validateNewUser(values));
    if (invalid) {
      invalid.focus();
      return;
    }
    submit.disabled = true;
    try {
      const user = await api.post("/api/admin/users", { username: values.username, password: values.password, role: values.role, confirm: true });
      form.reset();
      showMessage(message, "success", `Created user ${user.username} with the ${user.role} role.`);
      loadAudit();
    } catch (error) {
      showMessage(message, "error", detailedMessage(error), error.code);
      if (error.code === "VALIDATION_ERROR" && /taken/i.test(error.serverMessage)) {
        showUserErrors({ username: "That username is already taken." }).focus();
      }
    } finally {
      form.elements.password.value = "";
      form.elements.confirmPassword.value = "";
      submit.disabled = false;
    }
  });
}

// --- page -----------------------------------------------------------------------------------------------

async function main() {
  const user = await initPage({ allowedRoles: ["admin"] });
  if (!user) {
    return;
  }
  setUpRulesForm();
  setUpAuditFilters();
  setUpUserForm();
  await Promise.all([loadRules(), loadAudit()]);
}

main();
