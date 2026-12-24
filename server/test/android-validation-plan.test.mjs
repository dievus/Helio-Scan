import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-validation-plan-"));
process.env.WORKSPACES_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-validation-plan-ws-"));

const { planValidation } = await import("../src/dynamic/android-modules/planner.js");
const { detectAdapters } = await import("../src/dynamic/android-modules/frameworks.js");
const { buildExercisePlan } = await import("../src/dynamic/android-modules/exercise.js");

const apk = {
  package: "com.example.app",
  framework_profile: { primary: { id: "flutter", label: "Flutter" } },
  components: {
    activities: [{
      name: "com.example.app.MainActivity",
      exported: true,
      intent_filters: [{ actions: ["android.intent.action.MAIN"], categories: ["android.intent.category.LAUNCHER"] }],
    }, {
      name: "com.example.app.LinkActivity",
      exported: true,
      intent_filters: [{ data: [{ scheme: "demo", host: "open", path: "/item" }] }],
    }],
    services: [],
    receivers: [],
    providers: [],
  },
  native_abis: ["arm64-v8a"],
  dex: { api_hits: { webview_javascript: true } },
};

test("maps unresolved findings to modules and records a validation plan", () => {
  const finding = {
    id: "FN-01",
    title: "TLS pinning is not implemented",
    impact: "Traffic can be intercepted.",
    status: "needs_validation",
  };
  const result = planValidation({
    findings: [finding],
    requested: [],
    availableModules: ["network", "ssl_pinning", "webview", "runtime_probe", "bypass", "native_hooks"],
    apk,
    framework: "flutter",
  });
  assert.ok(result.requested.includes("ssl_pinning"));
  assert.ok(result.requested.includes("network"));
  assert.ok(result.requested.includes("runtime_probe"));
  assert.equal(finding.validation_plan.state, "planned");
  assert.ok(finding.validation_plan.modules.includes("ssl_pinning"));
});

test("records manual validation when no module can exercise the finding", () => {
  const finding = {
    id: "FN-02",
    title: "A custom business rule is weak",
    impact: "Unknown effect.",
    status: "needs_validation",
  };
  const result = planValidation({
    findings: [finding],
    requested: [],
    availableModules: ["network", "ssl_pinning"],
    apk,
  });
  assert.equal(finding.validation_plan.state, "manual");
  assert.ok(result.manual.some((item) => item.id === "FN-02"));
});

test("non-Java frameworks get runtime inventory adapters", () => {
  const adapters = detectAdapters(apk);
  assert.ok(adapters.some((item) => item.id === "flutter"));
  assert.ok(adapters.some((item) => item.id === "native"));
  assert.ok(adapters.some((item) => item.id === "webview"));
});

test("exercise plan includes the login flow when credentials are stored", () => {
  const plan = buildExercisePlan({ apk, credentials: { username: "analyst", password: "secret" } });
  assert.ok(plan.steps.some((step) => step.id === "exercise:login"));
  assert.equal(plan.steps.find((step) => step.id === "exercise:login").type, "login");
});

test("exercise plan launches the app, opens deep links, and interacts", () => {
  const plan = buildExercisePlan({ apk, framework: "flutter" });
  assert.ok(plan.steps.some((step) => step.id === "exercise:launch"));
  assert.ok(plan.steps.some((step) => step.deepLink === "demo://open/item"));
  assert.ok(plan.steps.some((step) => step.id === "exercise:interact"));
  assert.equal(plan.coverage, "planned");
});
