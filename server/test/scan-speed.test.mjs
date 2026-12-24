import assert from "node:assert/strict";
import test from "node:test";
import { apkDecodeProfileForSpeed, effectiveAgentMaxSteps, resolveScanSpeed } from "../src/scan-speed.js";

test("depth profiles supply the default agent tool-call cap", () => {
  assert.equal(effectiveAgentMaxSteps(resolveScanSpeed("moderate").agentMaxSteps, null), 30);
  assert.equal(effectiveAgentMaxSteps(resolveScanSpeed("slow").agentMaxSteps, null), 90);
  assert.equal(effectiveAgentMaxSteps(resolveScanSpeed("deep").agentMaxSteps, null), 100);
});

test("zero means use the depth default, not unlimited", () => {
  assert.equal(effectiveAgentMaxSteps(60, 0), 60);
  assert.equal(effectiveAgentMaxSteps(60, null), 60);
});

test("a non-zero operator override wins", () => {
  assert.equal(effectiveAgentMaxSteps(30, 12), 12);
  assert.equal(effectiveAgentMaxSteps(100, 40), 40);
});

test("fast and turbo have no agent loop cap", () => {
  assert.equal(effectiveAgentMaxSteps(resolveScanSpeed("fast").agentMaxSteps, null), 0);
  assert.equal(effectiveAgentMaxSteps(resolveScanSpeed("turbo").agentMaxSteps, null), 0);
});

test("every scan speed decodes the full APK source tree for deterministic analysis", () => {
  for (const speed of ["turbo", "fast", "moderate", "slow", "deep"]) {
    assert.equal(apkDecodeProfileForSpeed(resolveScanSpeed(speed)), "full", speed);
  }
});
