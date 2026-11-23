// Upload page (analyst/admin). The checks here only give quick feedback; the server repeats
// every check (size, magic bytes, zip bomb, paths, symlinks) and is the authority.

import { api, friendlyMessage, messageForCode } from "./api.js";
import { badge, clearMessage, el, formatBytes, replace, showMessage } from "./dom.js";
import { initPage } from "./nav.js";
import { openTotal, SEVERITY_ORDER } from "./scan-view.js";
import { precheck } from "./upload-check.js";

function markInvalid(input, invalid) {
  // aria-invalid must be "true" (an empty value means "not invalid" to assistive tech).
  if (invalid) {
    input.setAttribute("aria-invalid", "true");
  } else {
    input.removeAttribute("aria-invalid");
  }
}

function renderResult(container, scan) {
  if (scan.status !== "completed") {
    showMessage(container, "error", `The upload was ${scan.status}. ${messageForCode(scan.error_code)}`, scan.error_code || "");
    return;
  }
  const summary = scan.summary || {};
  const total = openTotal(summary);
  const skipped = (scan.skipped_files || []).length;
  replace(
    container,
    el(
      "div",
      { class: "card", role: "status" },
      el("h2", {}, "Scan completed"),
      el(
        "dl",
        { class: "meta" },
        el("dt", {}, "File"),
        el("dd", { class: "mono" }, scan.original_filename),
        el("dt", {}, "Files analysed"),
        el("dd", {}, String(scan.file_count ?? "")),
        el("dt", {}, "Findings"),
        el(
          "dd",
          {},
          total === 0
            ? "No findings"
            : SEVERITY_ORDER.filter((s) => summary[s]).map((s) => [badge(`${summary[s]} ${s}`, s), " "]),
        ),
        skipped ? [el("dt", {}, "Not analysed"), el("dd", {}, `${skipped} file(s) — see the scan page`)] : null,
      ),
      el("a", { class: "btn btn-primary", href: `scan.html?id=${encodeURIComponent(scan.id)}` }, "View findings"),
    ),
  );
}

async function main() {
  const user = await initPage({
    allowedRoles: ["admin", "analyst"],
    deniedTitle: "Uploading needs an analyst account",
    deniedMessage:
      "You are signed in as a viewer, which is read-only: you can browse scans and findings, but only " +
      "analysts and admins can upload projects. Ask an administrator if you need upload access.",
  });
  if (!user) {
    return;
  }

  const form = document.getElementById("upload-form");
  const input = document.getElementById("file");
  const info = document.getElementById("file-info");
  const button = document.getElementById("upload-button");
  const result = document.getElementById("upload-result");

  input.addEventListener("change", async () => {
    clearMessage(result);
    const file = input.files[0];
    if (!file) {
      info.textContent = "";
      markInvalid(input, false);
      return;
    }
    info.textContent = `Selected: ${file.name} (${formatBytes(file.size)})`;
    const problem = await precheck(file);
    markInvalid(input, Boolean(problem));
    if (problem) {
      showMessage(result, "error", problem);
    }
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearMessage(result);
    const file = input.files[0];
    const problem = await precheck(file);
    markInvalid(input, Boolean(problem));
    if (problem) {
      showMessage(result, "error", problem);
      input.focus();
      return;
    }

    const data = new FormData();
    data.append("file", file, file.name);
    button.disabled = true;
    button.textContent = "Uploading and scanning…";
    showMessage(result, "info", "Uploading and scanning. This can take a few seconds…");
    try {
      const scan = await api.upload("/api/scans", data);
      renderResult(result, scan);
      form.reset();
      info.textContent = "";
    } catch (error) {
      showMessage(result, "error", friendlyMessage(error), error.code);
    } finally {
      button.disabled = false;
      button.textContent = "Upload and scan";
    }
  });
}

main();
