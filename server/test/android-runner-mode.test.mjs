import test from "node:test";
import assert from "node:assert/strict";
import { config } from "../src/config.js";
import { isTransientAndroidSuiteFailure, resolveRequestedDeviceMode } from "../src/dynamic/android-runner.js";

test("requests without an explicit mode inherit the configured external device", () => {
  const previous = config.androidDeviceMode;
  try {
    config.androidDeviceMode = "external";
    // Status polling, screenshots, and module commands do not pass a mode.
    // They must resolve to the shared external runner instead of looking for
    // a review-specific emulator container that was never created.
    assert.equal(resolveRequestedDeviceMode(), "external");
    assert.equal(resolveRequestedDeviceMode(null), "external");
    assert.equal(resolveRequestedDeviceMode("emulator"), "emulator");
  } finally {
    config.androidDeviceMode = previous;
  }
});


test("classifies unreachable-runner failures as transient", () => {
  assert.equal(isTransientAndroidSuiteFailure({
    status: "failed",
    reason: "Android runner became unreachable during the scan. The modules were not skipped; retry once the runner and device are ready.",
    modules: [],
  }), true);
  assert.equal(isTransientAndroidSuiteFailure({ status: "failed", reason: "Android runner returned HTTP 503.", modules: [] }), true);
  assert.equal(isTransientAndroidSuiteFailure({ status: "failed", reason: "device offline", modules: [] }), true);
});

test("does not retry failures that already produced evidence", () => {
  assert.equal(isTransientAndroidSuiteFailure({
    status: "failed",
    modules: [{ status: "failed", reason: "The app crashed during instrumentation.", commands: [{ argv: ["shell", "am", "start"] }] }],
  }), false);
  assert.equal(isTransientAndroidSuiteFailure({
    status: "failed",
    reason: "The app crashed during instrumentation.",
    modules: [],
  }), false);
  assert.equal(isTransientAndroidSuiteFailure({ status: "confirmed", modules: [] }), false);
  assert.equal(isTransientAndroidSuiteFailure({
    status: "failed",
    reason: "Android suite timed out after 600s.",
    modules: [],
  }), false);
});
