// Accessible confirmation dialog built on the native <dialog> element (showModal gives focus
// trapping, Escape to cancel and an inert background for free). All content is built with el(),
// so nothing passed in is ever parsed as HTML.
//
//   const result = await confirmDialog({
//     title: "Suppress finding",
//     body: [intro, reasonField, confirmCheckbox],   // Nodes
//     confirmLabel: "Suppress",
//     isValid: () => boolean,       // re-checked on every input/change inside the dialog
//     onConfirm: async () => value, // throw to keep the dialog open and show the error
//     returnFocus: button,          // focused again when the dialog closes
//   });
//   // result: the onConfirm value, or null if cancelled

import { detailedMessage } from "./api.js";
import { el, showMessage } from "./dom.js";

let counter = 0;

export function confirmDialog({
  title, body = [], confirmLabel = "Confirm", danger = false, isValid = () => true, onConfirm, returnFocus = null,
}) {
  counter += 1;
  const titleId = `dialog-title-${counter}`;
  // Where focus goes when the dialog closes: the button that opened it (not every browser
  // focuses a button on click, so callers pass it explicitly).
  const opener = returnFocus || document.activeElement;
  const message = el("div", { class: "dialog-message", "aria-live": "polite" });
  const cancel = el("button", { type: "button", class: "btn btn-secondary" }, "Cancel");
  const confirm = el("button", { type: "submit", class: `btn ${danger ? "btn-danger" : "btn-primary"}` }, confirmLabel);
  const form = el(
    "form",
    { class: "dialog-form", novalidate: true },
    el("h2", { id: titleId }, title),
    body,
    message,
    el("div", { class: "dialog-actions" }, cancel, confirm),
  );
  const dialog = el("dialog", { class: "modal", "aria-labelledby": titleId }, form);

  const refresh = () => {
    confirm.disabled = !isValid();
  };

  return new Promise((resolve) => {
    let result = null;
    let busy = false;

    dialog.addEventListener("close", () => {
      dialog.remove();
      if (opener && typeof opener.focus === "function" && document.contains(opener)) {
        opener.focus();
      }
      resolve(result);
    });
    dialog.addEventListener("cancel", (event) => {
      if (busy) event.preventDefault(); // don't abandon a request in flight
    });
    cancel.addEventListener("click", () => {
      if (!busy) dialog.close();
    });
    form.addEventListener("input", refresh);
    form.addEventListener("change", refresh);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (busy || !isValid()) return;
      busy = true;
      confirm.disabled = true;
      cancel.disabled = true;
      confirm.setAttribute("aria-busy", "true");
      try {
        result = (await onConfirm()) ?? true;
        dialog.close();
      } catch (error) {
        showMessage(message, "error", detailedMessage(error), error.code);
        busy = false;
        cancel.disabled = false;
        confirm.removeAttribute("aria-busy");
        refresh();
      }
    });

    document.body.append(dialog);
    refresh();
    dialog.showModal();
    const first = form.querySelector("textarea, input, select");
    (first || cancel).focus();
  });
}

/** A labelled textarea with a live character counter. Returns {field, input}. */
export function textAreaField({ id, label, hint, max, rows = 4 }) {
  const hintId = `${id}-hint`;
  const countId = `${id}-count`;
  const input = el("textarea", { id, name: id, rows: String(rows), maxlength: String(max), "aria-describedby": `${hintId} ${countId}` });
  const count = el("span", { id: countId, class: "char-count", "aria-live": "polite" }, `0 / ${max}`);
  input.addEventListener("input", () => {
    count.textContent = `${input.value.trim().length} / ${max}`;
  });
  const field = el(
    "div",
    { class: "field" },
    el("label", { for: id }, label),
    input,
    el("p", { id: hintId, class: "hint" }, hint, " ", count),
  );
  return { field, input };
}

/** A checkbox with its label to the right. Returns {field, input}. */
export function checkboxField({ id, label }) {
  const input = el("input", { id, name: id, type: "checkbox" });
  return { field: el("div", { class: "field checkbox-field" }, input, el("label", { for: id }, label)), input };
}
