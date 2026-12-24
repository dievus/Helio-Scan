import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-ios-browser-"));
const workspacesDir = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-ios-browser-ws-"));
process.env.DATA_DIR = dataDir;
process.env.WORKSPACES_DIR = workspacesDir;

const { listIosEntries, previewIosEntry, readIosEntryBuffer, resolveIosPath } = await import("../src/review/ios-browser.js");
const { inspectIosBundle, inspectAndroidBundle } = await import("../src/archive.js");

const reviewId = "ios-review-1";
const review = { id: reviewId, filename: "HelioScan-Demo-Vulnerable.ipa", upload_path: "upload.zip" };
const reviewDir = path.join(dataDir, "reviews", reviewId);

function installFixture() {
  fs.mkdirSync(reviewDir, { recursive: true });
  fs.copyFileSync(
    path.resolve(here, "../../demo/ios/HelioScan-Demo-Vulnerable.ipa"),
    path.join(reviewDir, "upload.zip"),
  );
}

test("resolves and lists iOS package entries", async () => {
  installFixture();
  assert.equal(resolveIosPath(review, null), path.join(reviewDir, "upload.zip"));
  const tree = await listIosEntries(review, null);
  assert.ok(tree.count >= 10);
  assert.ok(tree.entries.some((entry) => entry.path === "Payload/HelioScanDemo.app/Info.plist"));
  assert.ok(tree.entries.some((entry) => entry.path.endsWith("/embedded.mobileprovision")));
  assert.equal(tree.entries.find((entry) => entry.path.endsWith("/Info.plist")).kind, "text");
});

test("previews and downloads an iOS entry with confinement", async () => {
  installFixture();
  const preview = await previewIosEntry(review, null, "Payload/HelioScanDemo.app/Info.plist");
  assert.equal(preview.kind, "text");
  assert.match(preview.text, /com\.helioscan\.vulnerable/);
  const file = await readIosEntryBuffer(review, null, "Payload/HelioScanDemo.app/Info.plist");
  assert.ok(file.data.length > 0);
  await assert.rejects(
    () => previewIosEntry(review, null, "../../etc/passwd"),
    (error) => error.status === 404,
  );
});

test("classifies an IPA before Android package detection", async () => {
  const demoPath = path.resolve(here, "../../demo/ios/HelioScan-Demo-Vulnerable.ipa");
  assert.equal(await inspectIosBundle(demoPath), true);
  assert.equal(await inspectAndroidBundle(demoPath), false);
});

test("uses stored file entries when the container is not present", async () => {
  const context = {
    ios: {
      file_entries: {
        count: 1,
        truncated: false,
        entries: [{ path: "Payload/App.app/Info.plist", size: 10, directory: false }],
      },
    },
  };
  const tree = await listIosEntries({ id: "missing" }, context);
  assert.equal(tree.count, 1);
  assert.equal(tree.entries[0].kind, "text");
});
