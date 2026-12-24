import assert from "node:assert/strict";
import test from "node:test";

import { normalizePoc } from "../src/review/enrich.js";

test("complete adb component PoCs are ready without environment details", () => {
  const poc = normalizePoc({
    type: "adb",
    title: "Validate service ClaimSyncService",
    code: "adb shell am start-foreground-service -n com.sample.app/.ClaimSyncService",
    safety: "read_only",
    confidence: "medium",
    // Intentionally omit status — old generators left this blank and defaulted
    // to needs_environment_details even when the package/component were known.
    request: {
      commands: [{
        argv: ["shell", "am", "start-foreground-service", "-n", "com.sample.app/.ClaimSyncService"],
      }],
    },
  }, { impact: "exported service" });

  assert.equal(poc.status, "ready_for_manual_validation");
});

test("upgrades stale needs_environment_details when the adb command is complete", () => {
  const poc = normalizePoc({
    type: "adb",
    title: "Validate activity ClaimExportActivity",
    status: "needs_environment_details",
    code: "adb shell am start -n com.sample.app/.ClaimExportActivity",
    safety: "read_only",
    request: {
      commands: [{ argv: ["shell", "am", "start", "-n", "com.sample.app/.ClaimExportActivity"] }],
    },
  }, {});

  assert.equal(poc.status, "ready_for_manual_validation");
});

test("keeps needs_environment_details when the PoC still has operator placeholders", () => {
  const poc = normalizePoc({
    type: "http",
    title: "Replay with session",
    status: "ready_for_manual_validation",
    code: "curl -s -H 'Authorization: Bearer <TOKEN>' 'http://127.0.0.1:3000/api/accounts/2'",
    safety: "read_only",
    request: { path: "/api/accounts/2", method: "GET" },
  }, {});

  assert.equal(poc.status, "needs_environment_details");
});

test("discards invented app:// browser PoCs generated for native Android findings", () => {
  const poc = normalizePoc({
    type: "browser",
    title: "Trigger Static Progress Dialog",
    code: "browser: goto 'app://main'; assert_selector '#progress_overlay'; click '#toggle_btn'",
    safety: "state_changing",
    request: {
      method: "GOTO",
      path: "#main_view",
      steps: [{ id: "load_main", method: "assert_selector", path: "#main_view" }],
    },
  }, { title: "Public ProgressDialog instance exposed as static field" });
  assert.equal(poc, null);
});

test("renders structured step and cleanup objects instead of [object Object]", () => {
  const poc = normalizePoc({
    type: "manual",
    title: "Validate endpoint",
    code: "curl -s http://127.0.0.1:3000/health",
    steps: [
      { step: 1, action: "Open the main activity" },
      { method: "POST", path: "/logout", body: { all: true } },
    ],
    cleanup: [{ method: "POST", path: "/logout" }],
  }, {});
  assert.deepEqual(poc.steps, ["step: 1 · action: Open the main activity", "POST /logout body={\"all\":true}"]);
  assert.deepEqual(poc.cleanup, ["POST /logout"]);
  assert.ok(poc.steps.every((item) => !/\[object Object\]/.test(item)));
});
