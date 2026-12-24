import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-ios-"));
const workspacesDir = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-ios-ws-"));
process.env.DATA_DIR = dataDir;
process.env.WORKSPACES_DIR = workspacesDir;
process.env.REVIEW_KIT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../review-kit");

const { analyzeIos, iosCoverage, iosFindings, iosSummary } = await import("../src/review/ios.js");

const here = path.dirname(fileURLToPath(import.meta.url));
const demo = path.resolve(here, "../../demo/ios/HelioScan-Demo-Vulnerable.ipa");
const hardened = path.resolve(here, "../../demo/ios/HelioScan-Demo-Hardened.ipa");

test("parses the vulnerable demo IPA and surfaces iOS facts", async () => {
  const ios = await analyzeIos({ filePath: demo, timeoutMs: 60000 });
  const summary = iosSummary(ios);
  assert.equal(ios.format, "ipa");
  assert.equal(summary.bundle_id, "com.helioscan.vulnerable");
  assert.equal(summary.ats.allows_arbitrary_loads, true);
  assert.equal(summary.signing.profile_count, 1);
  assert.equal(summary.signing.get_task_allow, true);
  assert.equal(summary.entitlements.associated_domains.length, 2);
  assert.equal(summary.privacy.tracking, true);
  assert.ok(summary.trackers.includes("Firebase"));
  assert.ok(summary.defenses.jailbreak_detection);
  assert.ok(summary.defenses.anti_debug);
  assert.ok(summary.defenses.certificate_pinning);
  assert.ok(summary.urls.some((item) => item.scheme === "http"));
  assert.ok(ios.secret_hits.length >= 1);
  assert.ok(ios.frameworks.some((item) => /Firebase/.test(item.name)));
  assert.ok(ios.extensions.some((item) => /ShareExtension/.test(item.path) || /share/.test(item.bundle_id || "")));
  assert.equal(ios.binaries.length, 1);
});

test("produces deterministic iOS findings with evidence", async () => {
  const ios = await analyzeIos({ filePath: demo, timeoutMs: 60000 });
  const findings = iosFindings({ ios }, dataDir, {});
  const keys = findings.map((finding) => finding.key);
  for (const key of [
    "det.ios.ats.arbitrary_loads",
    "det.ios.ats.insecure_domains",
    "det.ios.ats.weak_tls",
    "det.ios.signing.get_task_allow",
    "det.ios.signing.expired_profile",
    "det.ios.storage.file_sharing",
    "det.ios.storage.keychain_always",
    "det.ios.storage.file_protection_none",
    "det.ios.platform.uiwebview",
    "det.ios.platform.webview_bridge",
    "det.ios.crypto.weak",
    "det.ios.network.http_urls",
  ]) {
    assert.ok(keys.includes(key), `${key} should be reported`);
  }
  for (const finding of findings) {
    assert.ok(Array.isArray(finding.evidence) && finding.evidence.length, `${finding.key} needs evidence`);
    assert.ok(finding.evidence[0].path, `${finding.key} needs an evidence path`);
  }
});

test("hardened demo does not report the high-confidence configuration findings", async () => {
  const ios = await analyzeIos({ filePath: hardened, timeoutMs: 60000 });
  const summary = iosSummary(ios);
  assert.equal(summary.ats.allows_arbitrary_loads, false);
  assert.equal(summary.signing.get_task_allow, false);
  assert.equal(summary.privacy.tracking, false);
  const findings = iosFindings({ ios }, dataDir, {});
  const keys = findings.map((finding) => finding.key);
  assert.equal(keys.includes("det.ios.ats.arbitrary_loads"), false);
  assert.equal(keys.includes("det.ios.signing.get_task_allow"), false);
  assert.equal(keys.includes("det.ios.storage.keychain_always"), false);
  assert.equal(keys.includes("det.ios.crypto.weak"), false);
  assert.equal(keys.includes("det.ios.privacy.privacy_manifest"), false);
});

test("parses an iOS source tree with entitlements, privacy manifest, and source findings", async () => {
  const ios = await analyzeIos({ filePath: path.resolve(here, "../../demo/ios/DemoSource"), timeoutMs: 30000 });
  const summary = iosSummary(ios);
  assert.equal(ios.format, "source");
  assert.equal(summary.bundle_id, "com.helioscan.source-demo");
  assert.equal(summary.ats.allows_arbitrary_loads, true);
  assert.equal(summary.signing.get_task_allow, true);
  assert.equal(summary.privacy.tracking, true);
  const findings = iosFindings({ ios }, dataDir, {});
  const keys = findings.map((finding) => finding.key);
  assert.ok(keys.includes("det.ios.ats.arbitrary_loads"));
  assert.ok(keys.includes("det.ios.storage.pasteboard"));
  assert.ok(keys.includes("det.ios.platform.uiwebview"));
});

test("coverage reports package artifacts and encryption limitations", async () => {
  const ios = await analyzeIos({ filePath: demo, timeoutMs: 60000 });
  const coverage = iosCoverage(ios);
  assert.equal(coverage.format, "ipa");
  assert.equal(coverage.files_total, coverage.files_scanned);
  assert.equal(coverage.privacy_manifests, 1);
  assert.equal(coverage.frameworks, 3);
  assert.equal(coverage.extensions, 1);
});
