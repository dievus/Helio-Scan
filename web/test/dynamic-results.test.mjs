import assert from "node:assert/strict";
import test from "node:test";
import { mergeDynamicResults, plannedDynamicResults, dynamicPlanResults, dynamicRunnableFindings, isAndroidRunnablePoc } from "../src/dynamic-results.js";

test("dynamic plan rows stay visible before their finding has an executed result", () => {
  const plan = dynamicPlanResults([
    { id: "FN-02", severity: "high", title: "SQL injection" },
    { id: "FN-12", severity: "low", title: "Unrestricted Content Provider Exported Without Permission" },
  ]);
  const planned = plannedDynamicResults([
    { id: "FN-02", severity: "high", title: "SQL injection", proof_of_concept: { type: "adb", code: "adb shell id" } },
  ], { android: true });
  const results = mergeDynamicResults([...plan, ...planned], [
    { id: "FN-02", status: "confirmed", title: "SQL injection" },
  ]);
  assert.deepEqual(results.map((item) => `${item.id}:${item.status}`), [
    "FN-02:confirmed",
    "FN-12:pending",
  ]);
});

test("dynamic plan adds the current candidate when older runs have no stored plan", () => {
  const plan = dynamicPlanResults(null, {
    current: { id: "FN-12", title: "Unrestricted Content Provider Exported Without Permission" },
  });
  assert.deepEqual(plan, [{
    id: "FN-12",
    severity: "medium",
    title: "Unrestricted Content Provider Exported Without Permission",
    status: "pending",
    reason: "Not run yet.",
  }]);
});

test("plans every finding with a PoC in severity order", () => {
  const planned = plannedDynamicResults([
    { id: "FN-03", severity: "medium", title: "Medium", proof_of_concept: { type: "adb" } },
    { id: "FN-01", severity: "critical", title: "Critical", proof_of_concept: { type: "adb" } },
    { id: "FN-02", severity: "high", title: "No PoC" },
    { id: "FN-04", severity: "low", title: "False positive", false_positive: true, proof_of_concept: { type: "adb" } },
  ]);
  assert.deepEqual(planned.map((item) => item.id), ["FN-01", "FN-03"]);
  assert.ok(planned.every((item) => item.status === "pending"));
});

test("merges completed results into the pending plan without growing the list", () => {
  const planned = plannedDynamicResults([
    { id: "FN-01", severity: "critical", title: "One", proof_of_concept: { type: "adb" } },
    { id: "FN-02", severity: "high", title: "Two", proof_of_concept: { type: "adb" } },
    { id: "FN-03", severity: "medium", title: "Three", proof_of_concept: { type: "adb" } },
  ]);
  const results = mergeDynamicResults(planned, [
    { id: "FN-02", status: "confirmed", title: "Two", commands: [] },
  ]);
  assert.equal(results.length, 3);
  assert.equal(results[0].status, "pending");
  assert.equal(results[1].status, "confirmed");
  assert.equal(results[2].status, "pending");
});

test("dynamicRunnableFindings returns only runnable probes", () => {
  const findings = [
    { id: "FN-01", proof_of_concept: { type: "adb", code: "adb shell id" } },
    { id: "FN-02", proof_of_concept: { type: "browser", code: "browser open https://example.test" } },
    { id: "FN-03", proof_of_concept: { type: "manual", code: "adb shell dumpsys package com.example" } },
    { id: "FN-04", proof_of_concept: { type: "http", code: "curl http://example.test" } },
    { id: "FN-05", proof_of_concept: { type: "adb", code: "adb shell id" }, false_positive: true },
  ];
  assert.deepEqual(dynamicRunnableFindings(findings, { android: true }).map((item) => item.id), ["FN-01", "FN-03"]);
  assert.equal(isAndroidRunnablePoc(findings[1]), false);
});

test("android planning excludes findings without a runnable device PoC", () => {
  const planned = plannedDynamicResults([
    { id: "FN-01", severity: "high", title: "Debug probe", proof_of_concept: { type: "adb", code: "adb shell id" } },
    { id: "FN-02", severity: "medium", title: "Manual curl only", proof_of_concept: { type: "manual", code: "curl http://example.test" } },
    { id: "FN-03", severity: "medium", title: "Browser javascript stub", proof_of_concept: { type: "browser", code: "javascript:alert(1)" } },
    { id: "FN-04", severity: "medium", title: "Manual adb probe", proof_of_concept: { type: "manual", code: "adb shell dumpsys package com.example" } },
    { id: "FN-05", severity: "low", title: "Empty manual", proof_of_concept: { type: "manual", code: "" } },
    { id: "FN-06", severity: "low", title: "WebView adb", proof_of_concept: { type: "browser", code: "adb shell am start -a android.intent.action.VIEW -d file:///x" } },
  ], { android: true });
  assert.deepEqual(planned.map((item) => item.id), ["FN-01", "FN-04", "FN-06"]);
});
