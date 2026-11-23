// Client-side upload pre-check (no DOM, so it is unit-tested in Node).
// Only quick feedback: the server repeats every check and is the authority.

import { formatBytes } from "./dom.js";

export const MAX_ZIP_BYTES = 10 * 1024 * 1024; // matches the server's default SCG_MAX_ZIP_BYTES
const ZIP_MAGIC = [0x50, 0x4b, 0x03, 0x04]; // "PK\x03\x04"

/** Returns null if the file looks acceptable, otherwise a user-facing error message. */
export async function precheck(file) {
  if (!file) {
    return "Choose a ZIP file to upload.";
  }
  if (!String(file.name || "").toLowerCase().endsWith(".zip")) {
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
