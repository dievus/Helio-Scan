import assert from "node:assert/strict";
import test from "node:test";

import { shouldAutoInstallReviewDevice } from "../src/device-auto-install.js";

test("auto-install is blocked while Android dynamic verification owns the device", () => {
  assert.equal(shouldAutoInstallReviewDevice({
    ready: true,
    dynamicRunning: true,
  }), false);
});

test("auto-install is blocked while a scan or suite is running", () => {
  assert.equal(shouldAutoInstallReviewDevice({ ready: true, scanRunning: true }), false);
  assert.equal(shouldAutoInstallReviewDevice({ ready: true, inUse: true }), false);
  assert.equal(shouldAutoInstallReviewDevice({ ready: false }), false);
});

test("auto-install runs once the device is idle and no verification is active", () => {
  assert.equal(shouldAutoInstallReviewDevice({
    ready: true,
    inUse: false,
    externalDevice: false,
    scanRunning: false,
    dynamicRunning: false,
  }), true);
});
