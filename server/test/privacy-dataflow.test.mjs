import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { privacyDataflowFindings } from "../src/review/privacy-dataflow.js";

function tempRepo() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-privacy-"));
}

function write(repo, rel, content) {
  const full = path.join(repo, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

function ids(findings) {
  return findings.map((finding) => finding.rule_id);
}

test("flags a tracking SDK with sensitive permissions and no consent control", () => {
  const repo = tempRepo();
  write(repo, "app/src/main/AndroidManifest.xml", [
    "<manifest>",
    '  <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />',
    "</manifest>",
  ].join("\n"));
  write(repo, "app/src/main/java/com/acme/App.kt", "import com.appsflyer.AppsFlyerLib\n");
  const findings = privacyDataflowFindings(repo);
  assert.ok(ids(findings).includes("det.privacy.tracking_without_consent"));
});

test("does not flag when a consent control is present", () => {
  const repo = tempRepo();
  write(repo, "app/src/main/AndroidManifest.xml", [
    "<manifest>",
    '  <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />',
    "</manifest>",
  ].join("\n"));
  write(repo, "app/src/main/java/com/acme/App.kt", [
    "import com.appsflyer.AppsFlyerLib",
    "fun start() { if (userConsent) AppsFlyerLib.getInstance().start() }",
  ].join("\n"));
  assert.deepEqual(privacyDataflowFindings(repo), []);
});

test("flags tracking over cleartext HTTP", () => {
  const repo = tempRepo();
  write(repo, "app/src/main/AndroidManifest.xml", [
    '<manifest android:usesCleartextTraffic="true">',
    '  <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />',
    "</manifest>",
  ].join("\n"));
  write(repo, "app/src/main/java/com/acme/App.kt", "import com.appsflyer.AppsFlyerLib\n");
  assert.ok(ids(privacyDataflowFindings(repo)).includes("det.privacy.tracking_cleartext"));
});

test("flags an iOS tracking SDK without an ATT description", () => {
  const repo = tempRepo();
  write(repo, "ios/Runner/Info.plist", "<plist><dict></dict></plist>\n");
  write(repo, "ios/Runner/AppDelegate.swift", "import FirebaseAnalytics\n");
  assert.ok(ids(privacyDataflowFindings(repo)).includes("det.privacy.att_description_missing"));
});
