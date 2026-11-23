// Tests for frontend/js/upload-check.js (client-side upload pre-check).
import assert from "node:assert/strict";
import { test } from "node:test";

const { precheck, MAX_ZIP_BYTES } = await import("../../frontend/js/upload-check.js");

function fakeFile(name, size, firstBytes = [0x50, 0x4b, 0x03, 0x04]) {
  return {
    name,
    size,
    slice: () => ({ arrayBuffer: async () => new Uint8Array(firstBytes).buffer }),
  };
}

test("limit matches the server default (10 MB)", () => {
  assert.equal(MAX_ZIP_BYTES, 10 * 1024 * 1024);
});

test("a normal zip passes", async () => {
  assert.equal(await precheck(fakeFile("project.zip", 2048)), null);
  assert.equal(await precheck(fakeFile("PROJECT.ZIP", 2048)), null);
  assert.equal(await precheck(fakeFile("exact.zip", MAX_ZIP_BYTES)), null);
});

test("missing file", async () => {
  assert.equal(await precheck(undefined), "Choose a ZIP file to upload.");
});

test("wrong extension", async () => {
  assert.equal(await precheck(fakeFile("project.tar.gz", 10)), "Only .zip files are accepted.");
  assert.equal(await precheck(fakeFile("zip", 10)), "Only .zip files are accepted.");
});

test("empty file", async () => {
  assert.equal(await precheck(fakeFile("empty.zip", 0)), "The selected file is empty.");
});

test("one byte over the limit", async () => {
  const message = await precheck(fakeFile("big.zip", MAX_ZIP_BYTES + 1));
  assert.match(message, /limit is 10 MB/);
});

test("renamed text file (wrong magic bytes)", async () => {
  const message = await precheck(fakeFile("notes.zip", 100, [0x68, 0x65, 0x6c, 0x6c]));
  assert.equal(message, "This file is not a valid ZIP archive.");
});

test("file shorter than the magic bytes", async () => {
  assert.equal(await precheck(fakeFile("tiny.zip", 2, [0x50, 0x4b])), "This file is not a valid ZIP archive.");
});
