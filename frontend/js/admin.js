// Admin page: rule config editor, audit log with filters, user accounts and user creation.
// Every account change goes through a confirmation dialog, and the server requires
// `confirm: true` and audits it; the dialog is the UI half of that rule.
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
  ROLE_DESCRIPTIONS,
  ROLES,
  RULE_NAMES,
  ruleChanges,
  rulesUpdateBody,
  SEVERITIES,
  USER_STATUS,
  userActions,
  validateChangeNote,
  validateNewUser,
  validatePasswordReset,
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

// --- user accounts --------------------------------------------------------------------------------------

const accounts = { me: null };

async function loadUsers() {
  const tbody = document.getElementById("account-rows");
  try {
    const { items } = await api.get("/api/admin/users");
    replace(tbody, items.map(userRow));
  } catch (error) {
    replace(tbody, emptyRow(5, friendlyMessage(error)));
  }
}

const ACTION_LABELS = { enable: "Enable…", disable: "Disable…", role: "Change role…", password: "Reset password…" };

function userRow(user) {
  const status = USER_STATUS[user.status] || { label: user.status, kind: "neutral" };
  const self = accounts.me && user.id === accounts.me.id;
  const buttons = userActions(user, accounts.me).map((action) =>
    el("button", {
      type: "button",
      class: "btn btn-secondary btn-small",
      "aria-label": `${ACTION_LABELS[action].replace("…", "")} ${user.username}`,
      onclick: (event) => ACTIONS[action](user, event.currentTarget),
    }, ACTION_LABELS[action]));
  return el(
    "tr",
    {},
    el("th", { scope: "row" }, el("span", { class: "mono" }, user.username), self ? el("span", { class: "subtle" }, " (you)") : null),
    el("td", {}, user.role),
    el("td", {}, badge(status.label, status.kind)),
    el("td", {}, formatDate(user.created_at)),
    el("td", {}, el("div", { class: "button-row" }, buttons)),
  );
}

async function accountChanged(text) {
  showMessage(document.getElementById("accounts-message"), "success", text);
  await Promise.all([loadUsers(), loadAudit()]);
}

function ackField(id, label) {
  return checkboxField({ id, label });
}

const ACTIONS = {
  async disable(user, opener) {
    const ack = ackField("disable-confirm", `I understand that ${user.username} is signed out now and can't sign in until enabled again.`);
    const done = await confirmDialog({
      title: `Disable ${user.username}?`,
      body: [el("p", {}, "The account can't sign in, and every open session ends at once. You can enable it again later."), ack.field],
      confirmLabel: "Disable account",
      danger: true,
      returnFocus: opener,
      isValid: () => ack.input.checked,
      onConfirm: () => api.post(`/api/admin/users/${encodeURIComponent(user.id)}/disable`, { confirm: true }),
    });
    if (done) await accountChanged(`Disabled ${user.username}.`);
  },

  async enable(user, opener) {
    const ack = ackField("enable-confirm", `I understand that ${user.username} can sign in again.`);
    const why = user.status === "disabled" ? "It was disabled by an admin." : "It is locked after too many wrong passwords.";
    const done = await confirmDialog({
      title: `Enable ${user.username}?`,
      body: [el("p", {}, why, " Enabling lets it sign in again with its current password."), ack.field],
      confirmLabel: "Enable account",
      returnFocus: opener,
      isValid: () => ack.input.checked,
      onConfirm: () => api.post(`/api/admin/users/${encodeURIComponent(user.id)}/enable`, { confirm: true }),
    });
    if (done) await accountChanged(`Enabled ${user.username}.`);
  },

  async role(user, opener) {
    const select = el("select", { id: "role-new" },
      ROLES.filter((r) => r !== user.role).map((r) => el("option", { value: r }, ROLE_DESCRIPTIONS[r])));
    const ack = ackField("role-confirm", `I understand that ${user.username}'s permissions change on their next request.`);
    const done = await confirmDialog({
      title: `Change the role of ${user.username}?`,
      body: [
        el("p", {}, `Current role: ${ROLE_DESCRIPTIONS[user.role] || user.role}.`),
        el("div", { class: "field" }, el("label", { for: "role-new" }, "New role"), select),
        ack.field,
      ],
      confirmLabel: "Change role",
      returnFocus: opener,
      isValid: () => ack.input.checked,
      onConfirm: () => api.post(`/api/admin/users/${encodeURIComponent(user.id)}/role`, { role: select.value, confirm: true }),
    });
    if (done) await accountChanged(`${user.username} is now ${done.role}.`);
  },

  async password(user, opener) {
    const self = accounts.me && user.id === accounts.me.id;
    const field = (id, label) => {
      const input = el("input", { id, type: "password", autocomplete: "new-password", maxlength: "72", "aria-describedby": `${id}-error` });
      const error = el("p", { id: `${id}-error`, class: "field-error", "aria-live": "polite" });
      return { input, error, node: el("div", { class: "field" }, el("label", { for: id }, label), input, error) };
    };
    const pw = field("reset-password", "New password");
    const again = field("reset-password-confirm", "Repeat new password");
    const ack = ackField("reset-confirm", self
      ? "I understand that I'll be signed out and must sign in with the new password."
      : `I understand that ${user.username} is signed out now, and I'll give them the new password over a separate channel.`);
    const check = () => {
      const errors = validatePasswordReset({ password: pw.input.value, confirmPassword: again.input.value });
      pw.error.textContent = pw.input.value ? errors.password || "" : "";
      again.error.textContent = again.input.value ? errors.confirmPassword || "" : "";
      return Object.keys(errors).length === 0;
    };
    const done = await confirmDialog({
      title: `Reset the password of ${user.username}?`,
      body: [
        el("p", {}, "At least 12 characters. Every open session of the account ends.",
          user.status === "disabled" ? " The account stays disabled." : ""),
        pw.node, again.node, ack.field,
      ],
      confirmLabel: "Reset password",
      danger: true,
      returnFocus: opener,
      isValid: () => check() && ack.input.checked,
      onConfirm: () => api.post(`/api/admin/users/${encodeURIComponent(user.id)}/password`, { password: pw.input.value, confirm: true }),
    });
    pw.input.value = "";
    again.input.value = "";
    if (done && self) {
      window.location.assign("index.html"); // our own sessions just ended
    } else if (done) {
      await accountChanged(`Reset the password of ${user.username}.`);
    }
  },
};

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
    // Creating an account (an admin above all) is high-impact: confirm what is about to happen.
    const ack = checkboxField({
      id: "create-confirm",
      label: `I understand that ${values.username} will be able to sign in as ${values.role}.`,
    });
    let failure = null;
    const user = await confirmDialog({
      title: "Create this account?",
      body: [
        el("p", {}, "Username: ", el("strong", { class: "mono" }, values.username)),
        el("p", {}, "Role: ", el("strong", {}, ROLE_DESCRIPTIONS[values.role])),
        ack.field,
      ],
      confirmLabel: "Create account",
      danger: values.role === "admin",
      returnFocus: submit,
      isValid: () => ack.input.checked,
      onConfirm: async () => {
        try {
          return await api.post("/api/admin/users", { username: values.username, password: values.password, role: values.role, confirm: true });
        } catch (error) {
          if (error.code === "VALIDATION_ERROR" && /taken/i.test(error.serverMessage)) {
            failure = error; // show it next to the field instead of in the dialog
            return null;
          }
          throw error; // keeps the dialog open with the error
        }
      },
    });
    form.elements.password.value = "";
    form.elements.confirmPassword.value = "";
    if (failure) {
      showMessage(message, "error", detailedMessage(failure), failure.code);
      showUserErrors({ username: "That username is already taken." }).focus();
    } else if (user && user !== true) {
      form.reset();
      showMessage(message, "success", `Created user ${user.username} with the ${user.role} role.`);
      await Promise.all([loadUsers(), loadAudit()]);
    }
  });
}

// --- page -----------------------------------------------------------------------------------------------

async function main() {
  const user = await initPage({ allowedRoles: ["admin"] });
  if (!user) {
    return;
  }
  accounts.me = user;
  setUpRulesForm();
  setUpAuditFilters();
  setUpUserForm();
  await Promise.all([loadRules(), loadAudit(), loadUsers()]);
}

main();
