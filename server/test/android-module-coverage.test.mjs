import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-qa-coverage-"));
process.env.WORKSPACES_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-qa-coverage-ws-"));

const { androidModuleCoverage } = await import("../src/dynamic/android-suite.js");

test("network module without captured traffic is not a negative result", () => {
  const coverage = androidModuleCoverage({
    id: "network",
    kind: "network",
    status: "not_reproduced",
    reason: "No HTTP or HTTPS traffic was captured.",
    commands: [],
    observations: [],
  });
  assert.equal(coverage.status, "not_exercised");
  assert.equal(coverage.exercised, false);
});

test("network module with an exchange is tested negative", () => {
  const coverage = androidModuleCoverage({
    id: "network",
    kind: "network",
    status: "not_reproduced",
    exchanges: [{ id: "x", url: "https://api.example.com/" }],
    observations: [],
    commands: [],
  });
  assert.equal(coverage.status, "tested_negative");
  assert.equal(coverage.exercised, true);
});

test("frida module without target events is not exercised", () => {
  const coverage = androidModuleCoverage({
    id: "webview",
    kind: "frida",
    status: "not_reproduced",
    observations: [{ type: "webview.ready", signal: false }],
    commands: [],
  });
  assert.equal(coverage.status, "not_exercised");
  assert.equal(coverage.exercised, false);
});

test("ssl pinning needs a TLS hook, not just a loaded bypass script", () => {
  const coverage = androidModuleCoverage({
    id: "ssl_pinning",
    kind: "frida",
    status: "not_reproduced",
    observations: [{ type: "bypass.emulatorCheck", signal: true }],
    commands: [],
  });
  assert.equal(coverage.status, "not_exercised");
});

test("component commands that ran are tested negative", () => {
  const coverage = androidModuleCoverage({
    id: "components",
    kind: "commands",
    status: "not_reproduced",
    reason: "2 succeeded of 2 commands.",
    commands: [{ id: "component:receiver:X", exit_code: 0, stdout: "Broadcast completed: result=0" }],
    observations: [],
  });
  assert.equal(coverage.status, "tested_negative");
  assert.equal(coverage.exercised, true);
});

test("deep storage with parsed rows is tested negative", () => {
  const coverage = androidModuleCoverage({
    id: "storage_deep",
    kind: "commands",
    status: "not_reproduced",
    data_dumps: [{ table: "kv", row_count: 2 }],
    commands: [{ id: "storage_deep:databases", exit_code: 0, stdout: "### kv" }],
  });
  assert.equal(coverage.status, "tested_negative");
  assert.equal(coverage.exercised, true);
});

test("backup without an archive is not exercised", () => {
  const coverage = androidModuleCoverage({
    id: "backup",
    kind: "commands",
    status: "not_reproduced",
    commands: [{ id: "backup:app-data", exit_code: 0, file_bytes: 0, stdout: "Now unlock your device" }],
    observations: [],
  });
  assert.equal(coverage.status, "not_exercised");
});

test("injection module uses command coverage, not inventory coverage", () => {
  const coverage = androidModuleCoverage({
    id: "injection",
    kind: "injection",
    status: "inconclusive",
    reason: "39 probes ran without a confirmed signal.",
    commands: [{ id: "injection:provider", exit_code: 0, stdout: "No result found." }],
    observations: [],
  });
  assert.equal(coverage.status, "inconclusive");
  assert.equal(coverage.exercised, true);
});

test("inventory modules are informational, not security negatives", () => {
  const coverage = androidModuleCoverage({
    id: "supply_chain",
    kind: "inventory",
    status: "completed",
    commands: [],
    observations: [],
  });
  assert.equal(coverage.status, "informational");
  assert.equal(coverage.exercised, false);
});

test("inventory modules are informational even when their internal status is confirmed", () => {
  const coverage = androidModuleCoverage({
    id: "runtime_probe",
    kind: "frida",
    status: "confirmed",
    reason: "runtime.ready",
    observations: [{ type: "runtime.ready" }],
    commands: [],
  });
  assert.equal(coverage.status, "informational");
  assert.equal(coverage.exercised, false);
});

test("availability-only adapter events are not exercised", () => {
  const coverage = androidModuleCoverage({
    id: "webview",
    kind: "frida",
    status: "not_reproduced",
    observations: [
      { type: "webview.ready" },
      { type: "webview.settingsClass", name: "ContentSettingsAdapter" },
      { type: "webview.settingsHooked", hooked: 0 },
    ],
    commands: [],
  });
  assert.equal(coverage.status, "not_exercised");
  assert.equal(coverage.exercised, false);
});

test("runtime code loading makes the native modules applicable without packaged .so files", async () => {
  const { triageAndroid } = await import("../src/dynamic/android-triage.js");
  const apk = {
    package: "com.fixture",
    min_sdk: 28,
    target_sdk: 34,
    flags: {},
    permissions: [],
    components: { activities: [], services: [], receivers: [], providers: [] },
    native_libraries: [],
    dex: { api_hits: { dynamic_code_loading: true, command_exec: true }, urls: [], secret_hits: [] },
  };
  const triage = triageAndroid({ apk });
  assert.equal(triage.modules.native.applicable, true);
  assert.equal(triage.modules.library_load.applicable, true);
});

test("an inventory module cannot create a generic confirmed runtime finding", async () => {
  const { applyAndroidScanResults } = await import("../src/dynamic/android-suite.js");
  const document = {
    findings: [{ id: "FN-01", severity: "medium", title: "Exported provider may leak data", status: "needs_validation", evidence: [] }],
    summary: {},
  };
  applyAndroidScanResults({
    document,
    target: "android://local-emulator",
    modules: [{
      id: "runtime_probe",
      label: "Runtime framework probe",
      kind: "frida",
      status: "confirmed",
      reason: "runtime.ready",
      observations: [{ type: "runtime.ready", count: 300, frameworks: [] }],
      commands: [],
    }],
  });
  assert.equal(document.findings.length, 1);
  assert.equal(document.findings[0].status, "needs_validation");
  assert.equal(document.findings.some((item) => /Runtime framework probe confirmed/i.test(String(item.title || ""))), false);
});
