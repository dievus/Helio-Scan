import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createZip } from "../src/zip.js";

// config.js creates DATA_DIR/WORKSPACES_DIR on import, so point them at temp
// directories before loading the module under test.
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-apk-browser-"));
const workspacesDir = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-apk-browser-ws-"));
process.env.DATA_DIR = dataDir;
process.env.WORKSPACES_DIR = workspacesDir;

const {
  contentTypeFor,
  decodeApk,
  listApkEntries,
  listDecoded,
  previewApkEntry,
  readDecodedFile,
  readManifest,
  resolveApkPath,
} = await import("../src/review/apk-browser.js");
const { config } = await import("../src/config.js");

const reviewId = "review-1";
const review = { id: reviewId, upload_path: "upload.apk" };
const reviewDir = path.join(dataDir, "reviews", reviewId);

function installFixture() {
  fs.mkdirSync(reviewDir, { recursive: true });
  const zip = createZip([
    { name: "AndroidManifest.xml", data: "<manifest package=\"com.example\" />" },
    { name: "classes.dex", data: Buffer.from([0x64, 0x65, 0x78, 0x00, 0x01]) },
    { name: "res/raw/config.json", data: "{\"debug\":true}" },
    { name: "assets/logo.png", data: Buffer.from([0x89, 0x50, 0x4e, 0x47]) },
  ]);
  fs.writeFileSync(path.join(reviewDir, "upload.apk"), zip);
}

test("resolves and lists APK entries", async () => {
  installFixture();
  assert.equal(resolveApkPath(review, null), path.join(reviewDir, "upload.apk"));
  const tree = await listApkEntries(review, null);
  assert.equal(tree.count, 4);
  const paths = tree.entries.map((entry) => entry.path);
  assert.ok(paths.includes("AndroidManifest.xml"));
  assert.ok(paths.includes("res/raw/config.json"));
  assert.equal(tree.entries.find((entry) => entry.path === "res/raw/config.json").kind, "text");
  assert.equal(tree.entries.find((entry) => entry.path === "assets/logo.png").kind, "image");
});

test("previews text and binary entries", async () => {
  const text = await previewApkEntry(review, null, "res/raw/config.json");
  assert.equal(text.kind, "text");
  assert.match(text.text, /debug/);
  const binary = await previewApkEntry(review, null, "classes.dex");
  assert.equal(binary.kind, "dex");
  assert.equal(binary.text, null);
});

test("does not resolve a client-supplied filename outside the review directory", () => {
  const outsideId = "review-outside";
  const outsideDir = path.join(dataDir, "reviews", outsideId);
  fs.mkdirSync(outsideDir, { recursive: true });
  fs.writeFileSync(path.join(dataDir, "outside.zip"), "not an apk");
  assert.equal(resolveApkPath({ id: outsideId, filename: "../../outside.zip" }, null), null);
});

test("rejects an entry that is not in the container", async () => {
  await assert.rejects(
    () => previewApkEntry(review, null, "../../etc/passwd"),
    (error) => error.status === 404,
  );
});

test("returns the decoded manifest from context", async () => {
  const manifest = await readManifest({ apk: { _evidence: { manifest_xml: "<manifest />" } } }, null);
  assert.equal(manifest, "<manifest />");
});

test("lists and reads decoded Java without escaping the root", () => {
  const javaDir = path.join(reviewDir, "_decompiled", "sources", "com", "example");
  fs.mkdirSync(javaDir, { recursive: true });
  fs.writeFileSync(path.join(javaDir, "MainActivity.java"), "class MainActivity {}\n");
  const tree = listDecoded(reviewId, "java");
  assert.equal(tree.available, true);
  assert.ok(tree.entries.some((entry) => entry.path.endsWith("MainActivity.java")));
  const file = readDecodedFile(reviewId, "java", "sources/com/example/MainActivity.java");
  assert.match(file.text, /MainActivity/);
  assert.throws(
    () => readDecodedFile(reviewId, "java", "../../../../etc/passwd"),
    (error) => error.status === 400,
  );
});

test("maps content types", () => {
  assert.match(contentTypeFor("AndroidManifest.xml"), /application\/xml/);
  assert.equal(contentTypeFor("assets/logo.png"), "image/png");
  assert.equal(contentTypeFor("classes.dex"), "application/octet-stream");
});

test("reports a background decode in progress via a temp directory", () => {
  const id = "review-preparing";
  fs.mkdirSync(path.join(dataDir, "reviews", id, "_apktool.tmp-123"), { recursive: true });
  const tree = listDecoded(id, "smali");
  assert.equal(tree.available, false);
  assert.equal(tree.preparing, true);
});

test("decodes atomically and caches the published tree", async () => {
  const id = "review-decode";
  const dir = path.join(dataDir, "reviews", id);
  fs.mkdirSync(dir, { recursive: true });
  fs.copyFileSync(path.join(reviewDir, "upload.apk"), path.join(dir, "upload.apk"));
  const fake = path.join(dataDir, "fake-jadx.sh");
  fs.writeFileSync(fake, "#!/bin/sh\nmkdir -p \"$2/sources\"\nprintf 'class Fake {}\\n' > \"$2/sources/Fake.java\"\n", { mode: 0o755 });
  const previous = config.jadxBin;
  config.jadxBin = fake;
  try {
    const first = await decodeApk({ id, upload_path: "upload.apk" }, "java");
    assert.equal(first.ok, true);
    assert.equal(first.files, 1);
    assert.equal(first.cached, false);
    const tree = listDecoded(id, "java");
    assert.equal(tree.available, true);
    assert.equal(tree.preparing, false);
    assert.ok(tree.entries.some((entry) => entry.path.endsWith("Fake.java")));
    const second = await decodeApk({ id, upload_path: "upload.apk" }, "java");
    assert.equal(second.cached, true);
  } finally {
    config.jadxBin = previous;
  }
});
