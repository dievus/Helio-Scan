import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-contracts-"));
process.env.WORKSPACES_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-contracts-ws-"));

const { ANDROID_SUITE_CATALOG, buildAndroidSuite, androidModuleCoverage } = await import("../src/dynamic/android-suite.js");
const { MODULE_META, moduleContract } = await import("../src/dynamic/android-modules/contract.js");
const { filterModuleCommands } = await import("../src/dynamic/android-modules/commands.js");

const apk = {
  package: "com.example.app",
  app: { min_sdk: 28, target_sdk: 34 },
  min_sdk: 28,
  target_sdk: 34,
  flags: {},
  permissions: [],
  components: {
    activities: [{
      name: "com.example.app.MainActivity",
      exported: true,
      intent_filters: [{ actions: ["android.intent.action.MAIN"], categories: ["android.intent.category.LAUNCHER"] }],
    }],
    services: [],
    receivers: [],
    providers: [],
  },
  dex: { api_hits: {}, urls: [], secret_hits: [] },
  native_libraries: [],
  signing: {},
};

test("every catalog module has a contract with adapters and preconditions", () => {
  for (const entry of ANDROID_SUITE_CATALOG) {
    assert.ok(MODULE_META[entry.id], `${entry.id} is missing from MODULE_META`);
    const contract = moduleContract(entry.id, entry);
    assert.ok(Array.isArray(contract.adapters) && contract.adapters.length, `${entry.id} has no adapters`);
    assert.ok(Array.isArray(contract.preconditions), `${entry.id} preconditions are not an array`);
  }
});

test("runtime_probe is dispatched as a Frida inventory probe, never as unavailable", () => {
  const plan = buildAndroidSuite({ context: { apk }, requested: ["runtime_probe"], allowStateChanging: false, findings: [] });
  const module = plan.modules.find((item) => item.id === "runtime_probe");
  assert.ok(module, "runtime_probe was not planned");
  assert.equal(module.kind, "frida");
  assert.notEqual(module.kind, "skip");
  assert.equal(androidModuleCoverage({ ...module, status: "completed" }).status, "informational");
});

test("commands from another known module are removed from this module's history", () => {
  const commands = [
    { id: "storage_deep:databases", stdout: "database", exit_code: 0 },
    { id: "library_load", stdout: "load", exit_code: 0 },
    { id: "generic-command", stdout: "generic", exit_code: 0 },
  ];
  const filtered = filterModuleCommands("library_load", commands, ["storage_deep", "library_load"]);
  assert.deepEqual(filtered.map((item) => item.id), ["library_load", "generic-command"]);
});

test("aliased modules keep their base and own prefixed commands", () => {
  const commands = [
    { id: "api_calls", stdout: "base", exit_code: 0 },
    { id: "api_calls:auth", stdout: "auth", exit_code: 0 },
    { id: "storage_deep", stdout: "other", exit_code: 0 },
  ];
  const filtered = filterModuleCommands("api_calls:auth", commands, ["api_calls", "api_calls:auth", "storage_deep"]);
  assert.deepEqual(filtered.map((item) => item.id), ["api_calls", "api_calls:auth"]);
});

test("component probing excludes the launcher but includes an exported non-launcher activity", () => {
  const apkWithComponents = {
    ...apk,
    components: {
      ...apk.components,
      activities: [
        ...apk.components.activities,
        {
          name: "com.example.app.ExportedActivity",
          exported: true,
          intent_filters: [{ actions: ["android.intent.action.VIEW"], data: [{ scheme: "demo", host: "open" }] }],
        },
      ],
    },
  };
  const plan = buildAndroidSuite({ context: { apk: apkWithComponents }, requested: ["components"], allowStateChanging: true, findings: [] });
  const module = plan.modules.find((item) => item.id === "components");
  assert.ok(module);
  const commands = (module.commands || []).map((command) => `${(command.argv || []).join(" ")} ${command.label || ""}`).join("\n");
  assert.ok(commands.includes("ExportedActivity"));
  assert.equal(/MainActivity/.test(commands), false);
});

test("component reachability includes bundled unprotected components but not ad noise or protected SDK internals", () => {
  const libraryApk = {
    ...apk,
    components: {
      activities: [
        ...apk.components.activities,
        {
          name: "com.auth0.android.provider.RedirectActivity",
          exported: true,
          intent_filters: [{
            actions: ["android.intent.action.VIEW"],
            categories: ["android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"],
            data: [{ scheme: "com.example.auth0", host: "auth.example.com", pathPrefix: "/callback" }],
          }],
        },
        { name: "androidx.compose.ui.tooling.PreviewActivity", exported: true, intent_filters: [] },
        { name: "com.facebook.ads.AdActivity", exported: true, intent_filters: [] },
      ],
      services: [{
        name: "com.google.android.gms.auth.api.signin.RevocationBoundService",
        exported: true,
        permission: "com.google.android.gms.auth.api.signin.permission.REVOCATION_NOTIFICATION",
      }],
      receivers: [],
      providers: [{
        name: "expo.modules.clipboard.ClipboardFileProvider",
        exported: true,
        authorities: ["com.example.app.clipboard"],
      }],
    },
  };
  const plan = buildAndroidSuite({ context: { apk: libraryApk }, requested: ["components"], allowStateChanging: true, findings: [] });
  const module = plan.modules.find((item) => item.id === "components");
  assert.ok(module);
  const commands = (module.commands || []).map((command) => `${(command.argv || []).join(" ")} ${command.label || ""}`).join("\n");
  assert.match(commands, /androidx\.compose\.ui\.tooling\.PreviewActivity/);
  assert.match(commands, /expo\.modules\.clipboard\.ClipboardFileProvider/);
  assert.match(commands, /-n com\.example\.app\/com\.auth0\.android\.provider\.RedirectActivity/);
  assert.doesNotMatch(commands, /AdActivity/);
  assert.doesNotMatch(commands, /RevocationBoundService/);
});

test("debuggable storage inspection reads values, not only directory listings", () => {
  const debuggable = { ...apk, flags: { ...apk.flags, debuggable: true } };
  const plan = buildAndroidSuite({ context: { apk: debuggable }, requested: ["storage"], allowStateChanging: false, findings: [] });
  const module = plan.modules.find((item) => item.id === "storage");
  assert.ok(module);
  assert.equal(module.kind, "commands");
  const ids = (module.commands || []).map((command) => command.id);
  assert.ok(ids.includes("storage:prefs-content"));
  assert.ok(ids.includes("storage:files-content"));
  assert.ok(ids.includes("storage:databases-content"));
});

test("publicReview removes cross-module commands from historical scans", async () => {
  const { publicReview } = await import("../src/store.js");
  const review = {
    id: "review-1",
    status: "completed",
    stage: "completed",
    logs: [],
    partial: {},
    android_scan: {
      status: "completed",
      modules: [
        { id: "storage_deep", kind: "commands", status: "confirmed", commands: [{ id: "storage_deep:databases", stdout: "db rows" }] },
        { id: "library_load", kind: "frida", status: "inconclusive", commands: [{ id: "storage_deep:databases", stdout: "db rows" }, { id: "library_load", stdout: "load" }] },
      ],
    },
  };
  const payload = publicReview(review);
  const library = payload.android_scan.modules.find((module) => module.id === "library_load");
  assert.deepEqual(library.commands.map((command) => command.id), ["library_load"]);
});

test("a default scan includes the runtime adapter inventory probe", () => {
  const plan = buildAndroidSuite({ context: { apk }, requested: [], allowStateChanging: false, findings: [] });
  assert.ok(plan.modules.some((module) => module.id === "runtime_probe"));
});

test("api_calls cannot overwrite the network finding's evidence history", async () => {
  const { applyAndroidScanResults } = await import("../src/dynamic/android-suite.js");
  const document = { findings: [], summary: {} };
  applyAndroidScanResults({
    document,
    target: "android://local-emulator",
    modules: [
      {
        id: "network",
        label: "Network and TLS interception",
        kind: "network",
        status: "confirmed",
        reason: "1 cleartext request observed",
        cleartext_count: 1,
        url_secret_count: 0,
        tls_failures: 0,
        observations: [{ type: "api.request", method: "GET", url: "http://example.test/", host: "example.test", cleartext: true }],
        commands: [{ id: "network-proxy", argv: ["mitmdump", "--listen-port", "8888"], exit_code: 0 }],
      },
      {
        id: "api_calls",
        label: "API call interception",
        kind: "frida",
        status: "confirmed",
        reason: "1 HTTP request observed",
        observations: [{ type: "api.request", method: "GET", url: "http://example.test/", scheme: "http" }],
        commands: [{ id: "api_calls", argv: ["frida", "-U", "-f", "com.test"], exit_code: 0 }],
      },
    ],
  });
  const networkFinding = document.findings.find((finding) => /Network traffic exposes cleartext/i.test(String(finding.title || "")));
  assert.ok(networkFinding, "expected a network finding");
  assert.equal(networkFinding.dynamic_validation?.module, "network");
  const validation = networkFinding.dynamic_validation || {};
  const owners = new Set([validation.module, ...(validation.modules || [])].filter(Boolean));
  // Consolidation may combine a network finding with an api_calls cleartext
  // finding. The modules are recorded, and unrelated storage evidence must not
  // be merged into this finding.
  assert.ok(owners.has("network"));
  assert.ok(owners.has("api_calls"));
  assert.equal((validation.commands || []).some((command) => String(command.id || "").startsWith("storage_deep")), false);
});

test("encrypted preferences are not reported as plaintext secrets", async () => {
  const { applyAndroidScanResults } = await import("../src/dynamic/android-suite.js");
  const module = (prefs) => ({
    id: "storage_deep",
    label: "Deep local storage",
    kind: "commands",
    status: "confirmed",
    reason: "8 succeeded of 8 commands.",
    commands: [
      { id: "storage_deep:list", exit_code: 0, stdout: "ACCESS=run-as\n--- /data/data/com.test\n" },
      { id: "storage_deep:prefs", exit_code: 0, stdout: prefs },
      { id: "storage_deep:databases", exit_code: 0, stdout: "" },
      { id: "storage_deep:files", exit_code: 0, stdout: "" },
      { id: "storage_deep:external", exit_code: 0, stdout: "" },
    ],
    data_dumps: [],
  });
  const encryptedDocument = { findings: [], summary: {} };
  applyAndroidScanResults({
    document: encryptedDocument,
    target: "android://emulator",
    modules: [module('--- /data/data/com.test/shared_prefs/session.xml\n<string name="encrypted_token">U2FsdGVkX1+abc123</string>\n')],
  });
  assert.equal(encryptedDocument.findings.some((finding) => /shared preferences|authentication state/i.test(String(finding.title || ""))), false);

  const androidxDocument = { findings: [], summary: {} };
  applyAndroidScanResults({
    document: androidxDocument,
    target: "android://emulator",
    modules: [module('--- /data/data/com.test/shared_prefs/secure_prefs.xml\n<string name="__androidx_security_crypto_encrypted_prefs_key_auth_token">U2FsdGVkX1+abc123</string>\n')],
  });
  assert.equal(androidxDocument.findings.some((finding) => /shared preferences|authentication state/i.test(String(finding.title || ""))), false);

  const plaintextDocument = { findings: [], summary: {} };
  applyAndroidScanResults({
    document: plaintextDocument,
    target: "android://emulator",
    modules: [module('--- /data/data/com.test/shared_prefs/session.xml\n<string name="auth_token">fixture-token-plaintext</string>\n')],
  });
  assert.ok(plaintextDocument.findings.some((finding) => /shared preferences|authentication state/i.test(String(finding.title || "")) && finding.status === "confirmed"));
});
