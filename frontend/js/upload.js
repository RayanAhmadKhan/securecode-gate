// Upload page (analyst/admin). The checks here only give quick feedback; the server repeats
// every check (size, magic bytes, zip bomb, paths, symlinks) and is the authority.

import { api, friendlyMessage, messageForCode } from "./api.js";
import { badge, clearMessage, el, formatBytes, replace, SEVERITIES, showMessage } from "./dom.js";
import { initPage } from "./nav.js";

export const MAX_ZIP_BYTES = 10 * 1024 * 1024;
const ZIP_MAGIC = [0x50, 0x4b, 0x03, 0x04]; // "PK\x03\x04"

/** Returns null if the file looks acceptable, or a user-facing error message. */
export async function precheck(file) {
  if (!file) {
    return "Choose a ZIP file to upload.";
  }
  if (!file.name.toLowerCase().endsWith(".zip")) {
    return "Only .zip files are accepted.";
  }
  if (file.size === 0) {
    return "The selected file is empty.";
  }
  if (file.size > MAX_ZIP_BYTES) {
    return `The file is ${formatBytes(file.size)}; the limit is 10 MB.`;
  }
  const header = new Uint8Array(await file.slice(0, 4).arrayBuffer());
  if (!ZIP_MAGIC.every((byte, i) => header[i] === byte)) {
    return "This file is not a valid ZIP archive.";
  }
  return null;
}

function renderResult(container, scan) {
  if (scan.status !== "completed") {
    showMessage(
      container,
      "error",
      `The upload was ${scan.status}. ${messageForCode(scan.error_code)}`,
      scan.error_code || "",
    );
    return;
  }
  const summary = scan.summary || {};
  const total = SEVERITIES.reduce((sum, s) => sum + (summary[s] || 0), 0);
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
            : SEVERITIES.filter((s) => summary[s]).map((s) => [badge(`${summary[s]} ${s}`, s), " "]),
        ),
      ),
      el("a", { class: "btn btn-primary", href: `scan.html?id=${encodeURIComponent(scan.id)}` }, "View findings"),
    ),
  );
}

async function main() {
  const user = await initPage({ allowedRoles: ["admin", "analyst"] });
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
      return;
    }
    info.textContent = `Selected: ${file.name} (${formatBytes(file.size)})`;
    const problem = await precheck(file);
    input.toggleAttribute("aria-invalid", Boolean(problem));
    if (problem) {
      showMessage(result, "error", problem);
    }
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearMessage(result);
    const file = input.files[0];
    const problem = await precheck(file);
    if (problem) {
      input.setAttribute("aria-invalid", "true");
      showMessage(result, "error", problem);
      input.focus();
      return;
    }
    input.removeAttribute("aria-invalid");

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
