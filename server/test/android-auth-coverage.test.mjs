import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { applyAndroidScanResults, buildTestEnvironment, deriveIdorModule, expandAndroidAuthCoverage } from "../src/dynamic/android-suite.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const runnerSource = fs.readFileSync(path.join(here, "../../android-runner/server.mjs"), "utf8");
const bypassSource = fs.readFileSync(path.join(here, "../../android-runner/frida/bypass.js"), "utf8");
const integrityGateSource = fs.readFileSync(path.join(here, "../../android-runner/lib/integrity-gate.mjs"), "utf8");

const catalog = [
  { id: "login", label: "Credentialed access", kind: "login", safety: "state_changing" },
  { id: "bypass", label: "Root/emulator defense bypass", kind: "frida", safety: "read_only" },
  { id: "ssl_pinning", label: "SSL/TLS pinning bypass", kind: "frida", safety: "read_only" },
  { id: "components", label: "Exported component reachability", kind: "commands", safety: "state_changing" },
  { id: "network", label: "Network and TLS interception", kind: "network", safety: "read_only" },
  { id: "backup", label: "Backup exposure", kind: "skip", safety: "read_only" },
];

test("does not duplicate modules when no login was selected", () => {
  const withoutLogin = catalog.filter((module) => module.id !== "login");
  const coverage = expandAndroidAuthCoverage(withoutLogin, { hasCredentials: true });
  assert.equal(coverage.authenticated, false);
  assert.equal(coverage.modules.length, withoutLogin.length);
  assert.equal(coverage.modules.some((module) => module.id.endsWith("@authenticated")), false);
});

test("runs defense bypass and unpinning before login, then each selected module once", () => {
  const coverage = expandAndroidAuthCoverage(catalog, { hasCredentials: true });
  assert.equal(coverage.authenticated, true);
  assert.deepEqual(
    coverage.modules.map((module) => module.id),
    ["bypass", "ssl_pinning", "login", "components", "network", "backup"],
  );
  assert.equal(coverage.modules.find((module) => module.id === "bypass").auth_context, "bootstrap");
  assert.equal(coverage.modules.find((module) => module.id === "ssl_pinning").auth_context, "bootstrap");
  assert.equal(coverage.modules.find((module) => module.id === "login").auth_context, "bootstrap");
  assert.equal(coverage.modules.find((module) => module.id === "network").auth_context, "authenticated");
  assert.equal(coverage.modules.find((module) => module.id === "backup").auth_context, "not_applicable");
  assert.equal(coverage.modules.some((module) => module.id.includes("@")), false);
  assert.equal(coverage.modules.find((module) => module.id === "network").label, "Network and TLS interception");
  assert.ok(coverage.modules.findIndex((module) => module.id === "login") > 0, "login must not run before preflight");
});

test("IDOR derivation uses the api_calls result from the same context", () => {
  const results = [
    {
      id: "api_calls",
      base_id: "api_calls",
      auth_context: "unauthenticated",
      observations: [{ type: "api.idor_result", status: "protected" }],
    },
    {
      id: "api_calls@authenticated",
      base_id: "api_calls",
      auth_context: "authenticated",
      observations: [{ type: "api.idor_result", status: "confirmed" }],
    },
  ];
  const derived = deriveIdorModule({ id: "idor@authenticated", auth_context: "authenticated" }, results);
  assert.equal(derived.status, "confirmed");
  assert.match(derived.reason, /different data/i);
});

test("purges credentialed-access runtime findings from older reports", () => {
  const document = {
    findings: [{
      id: "ME-01",
      severity: "medium",
      category: "security",
      title: "Credentialed access confirmed by runtime testing",
      status: "confirmed",
      dynamic_validation: { module: "login" },
    }],
  };
  const applied = applyAndroidScanResults({ document, modules: [], target: "android://local-emulator" });
  assert.equal(applied.purged, 1);
  assert.equal(document.findings.length, 0);
});


test("per-module launcher functions never reference the request-level variable", () => {
  const signatures = [...runnerSource.matchAll(/^async function (\w+)\(([^)]*)\)/gm)];
  const names = [];
  for (const match of signatures) {
    if (!match[2].includes("moduleLauncher")) continue;
    names.push(match[1]);
    const start = match.index;
    const next = runnerSource.indexOf("\nasync function ", start + 1);
    const body = runnerSource.slice(start, next > start ? next : undefined);
    assert.doesNotMatch(body, /\blauncherActivity\b/, `${match[1]} must use moduleLauncher`);
  }
  for (const name of ["runMonkeyModule", "runFridaModule", "runNetworkModule", "runObjectionModule", "runInjectionModule"]) {
    assert.ok(names.includes(name), `${name} must accept moduleLauncher`);
    assert.match(runnerSource, new RegExp(`${name}\\(module, packageName, moduleLauncher\\)`));
  }
});

test("inconclusive bypass environment failure is not downgraded to not_reproduced", () => {
  const finding = {
    id: "FN-04",
    severity: "medium",
    status: "confirmed",
    title: "Root, emulator, or debugger defenses can be bypassed",
  };
  const document = { findings: [finding], summary: { counts: {} } };
  const modules = [{
    id: "bypass",
    label: "Root/emulator defense bypass",
    kind: "frida",
    status: "inconclusive",
    reason: "The app did not start for instrumentation, so the hooked APIs were not exercised. This is an environment result, not a security finding. Failed to spawn: unable to find application with identifier.",
    observations: [],
    commands: [],
  }];
  applyAndroidScanResults({ document, modules, target: "android://local-emulator" });
  assert.equal(modules[0].status, "inconclusive");
  assert.match(modules[0].reason, /environment result/i);
  assert.ok(document.findings.some((item) => /Root, emulator, or debugger defenses can be bypassed/.test(item.title)));
});

test("confirmed bypass without an application defense check still becomes not_reproduced", () => {
  const document = {
    findings: [{
      id: "FN-04",
      severity: "medium",
      status: "confirmed",
      title: "Root, emulator, or debugger defenses can be bypassed",
    }],
    summary: { counts: {} },
  };
  const modules = [{
    id: "bypass",
    label: "Root/emulator defense bypass",
    kind: "frida",
    status: "confirmed",
    reason: "2 risky runtime events observed",
    observations: [{ type: "bypass.emulatorCheck", bypassed: true }],
    commands: [],
  }];
  applyAndroidScanResults({ document, modules, target: "android://local-emulator" });
  assert.equal(modules[0].status, "not_reproduced");
  assert.match(modules[0].reason, /No application defense check was observed/i);
});

test("runner recovers from legacy emulator SIGSEGV and reports a missing app as environmental", () => {
  assert.match(runnerSource, /emulator crashed; switching to modern swangle renderer for recovery/);
  assert.match(runnerSource, /The app is not installed on the device after an emulator reset/);
});

test("confirmed dynamic evidence promotes a needs-validation finding", () => {
  const document = {
    findings: [{
      id: "HI-01",
      title: "Exported activity is reachable",
      severity: "high",
      category: "security",
      status: "needs_validation",
      dynamic_validation: { module: "components" },
    }],
  };
  const applied = applyAndroidScanResults({
    document,
    modules: [{ id: "components", label: "Exported component reachability", status: "confirmed", commands: [], observations: [], reason: "reachable" }],
    target: "android://local-emulator",
  });
  assert.equal(document.findings[0].status, "confirmed");
  assert.equal(document.findings[0].confirmed_by, "android_scan");
  assert.equal(document.findings[0].validation.method, "dynamic");
  assert.ok(applied.updated >= 1);
});

test("confirmed dynamic evidence does not override a false positive", () => {
  const document = {
    findings: [{
      id: "HI-01",
      title: "Exported activity is reachable",
      severity: "high",
      category: "security",
      status: "needs_validation",
      false_positive: true,
      dynamic_validation: { module: "components" },
    }],
  };
  applyAndroidScanResults({
    document,
    modules: [{ id: "components", label: "Exported component reachability", status: "confirmed", commands: [], observations: [] }],
    target: "android://local-emulator",
  });
  assert.equal(document.findings[0].status, "needs_validation");
});

test("native startup gates are detected and skipped, not auto-bypassed", () => {
  assert.match(runnerSource, /async function detectNativeStartupGate/);
  assert.match(runnerSource, /Native startup gate blocked the app UI/);
  assert.match(runnerSource, /function gateSkipReason/);
  assert.match(runnerSource, /UnsatisfiedLinkError\|EM_AARCH64\|SoLoaderDSONotFoundError/);
  const bypassSource = fs.readFileSync(path.join(here, "../../android-runner/frida/bypass.js"), "utf8");
  assert.doesNotMatch(bypassSource, /libnativegate|NativeGate|native_gate/i);
});

test("Play Integrity and App Check failures are classified as a gate, not a login failure", () => {
  assert.match(integrityGateSource, /PLAY_STORE_VERSION_OUTDATED/);
  assert.match(integrityGateSource, /APP_CHECK_TOKEN_INVALID|FirebaseAppCheckException/);
  assert.match(runnerSource, /gate: "play_integrity"/);
  assert.match(integrityGateSource, /server-enforced gate, not invalid credentials/i);
  assert.doesNotMatch(bypassSource, /helio-scan-integrity-token/);
});

test("test environment records the Play Integrity gate and server-side limitation", () => {
  const environment = buildTestEnvironment([
    { id: "login", observations: [{ type: "login.gate", gate: "play_integrity", code: "PLAY_STORE_VERSION_OUTDATED" }] },
  ], { android_scan: { gate: { type: "play_integrity", reason: "PLAY_STORE_VERSION_OUTDATED" } } });
  assert.ok(environment);
  assert.ok(environment.actions.some((action) => /Google Play Integrity or Firebase App Check rejected/i.test(action)));
  assert.ok(environment.caveats.some((caveat) => /enforced server-side/i.test(caveat)));
});

test("tapjacking with no filter observations does not create a finding", () => {
  const document = { findings: [], summary: {}, metadata: {} };
  applyAndroidScanResults({
    document,
    modules: [{
      id: "tapjacking",
      label: "Tapjacking and overlays",
      kind: "frida",
      status: "not_reproduced",
      reason: "137 runtime events observed; none matched the risky pattern.",
      observations: [{ type: "tapjacking.ready" }],
    }],
    target: "android://local-emulator",
  });
  assert.equal((document.findings || []).some((finding) => /tapjacking/i.test(String(finding.title || ""))), false);
});

test("XSS DOM payloads split the marker so reflected source cannot match", () => {
  const suiteSource = fs.readFileSync(path.join(here, "../src/dynamic/android-suite.js"), "utf8");
  assert.doesNotMatch(suiteSource, /'HELIOSCAN_XSS'/);
  assert.match(suiteSource, /'HELIOSCAN_'\+'XSS'/);
  assert.match(runnerSource, /stripInjectionPayload\(parsedUiText \|\| uiXml, payloadValue\)/);
});
