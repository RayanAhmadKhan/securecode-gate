// Safe DOM helpers. All text goes through textContent / text nodes, never innerHTML,
// so data from the API (file names, code snippets, messages) can never become markup.

const URL_ATTRIBUTES = new Set(["href", "src", "action"]);

function isSafeUrl(value) {
  // Only relative links and http(s). Blocks javascript:, data:, vbscript: and similar.
  const trimmed = String(value).trim().toLowerCase();
  return !/^[a-z][a-z0-9+.-]*:/.test(trimmed) || trimmed.startsWith("https:") || trimmed.startsWith("http:");
}

/**
 * Create an element.
 *   el("a", { href: "scan.html", class: "btn" }, "Open")
 * Props: class, text, dataset, on<event> (function), any other attribute (string/number/true).
 * Children: Nodes or strings (strings become text nodes).
 */
export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === null || value === undefined || value === false) {
      continue;
    }
    if (key === "class") {
      node.className = value;
    } else if (key === "text") {
      node.textContent = String(value);
    } else if (key === "dataset") {
      Object.assign(node.dataset, value);
    } else if (key.startsWith("on") && typeof value === "function") {
      node.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (URL_ATTRIBUTES.has(key) && !isSafeUrl(value)) {
      continue;
    } else {
      node.setAttribute(key, value === true ? "" : String(value));
    }
  }
  append(node, children);
  return node;
}

function append(node, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) {
      continue;
    }
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

/** Replace all children of `node` (safe alternative to innerHTML = ...). */
export function replace(node, ...children) {
  node.replaceChildren();
  append(node, children);
}

/**
 * Show a message in a live region. kind: "error" | "success" | "info" | "warning".
 * Errors use role="alert" (announced immediately); others use role="status".
 */
export function showMessage(container, kind, text, code = "") {
  const box = el(
    "div",
    { class: `alert alert-${kind}`, role: kind === "error" ? "alert" : "status" },
    text,
    code ? el("span", { class: "code", text: `Code: ${code}` }) : null,
  );
  replace(container, box);
}

export function clearMessage(container) {
  container.replaceChildren();
}

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) {
    return "";
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatDate(iso) {
  if (!iso) {
    return "";
  }
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? String(iso) : date.toLocaleString();
}

export function badge(value, kind = value) {
  const safeKind = /^[a-z]+$/.test(String(kind)) ? kind : "neutral";
  return el("span", { class: `badge badge-${safeKind}`, text: value });
}

export const SEVERITIES = ["critical", "high", "medium", "low"];
