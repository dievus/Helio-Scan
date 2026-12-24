import test from "node:test";
import assert from "node:assert/strict";

import {
  normalizeAndroidScanConfig,
  readAndroidScanConfig,
  writeAndroidScanConfig,
} from "../src/android-scan-config.js";

function memoryStorage() {
  const values = new Map();
  return {
    getItem: (key) => (values.has(key) ? values.get(key) : null),
    setItem: (key, value) => { values.set(key, String(value)); },
    removeItem: (key) => { values.delete(key); },
  };
}

const options = {
  validModuleIds: ["supply_chain", "login", "components", "injection"],
  validDeviceModes: ["emulator", "playstore", "external"],
  validApiLevels: [34, 35, 36],
};

test("saves and restores the latest select-all configuration for a review", () => {
  const storage = memoryStorage();
  writeAndroidScanConfig("review-1", {
    modules: ["supply_chain", "login", "components", "injection"],
    allow_state_changing: true,
    deep_ui_discovery: true,
    device_mode: "emulator",
    api_level: 35,
  }, options, storage);

  const restored = readAndroidScanConfig("review-1", options, storage);
  assert.deepEqual(restored.modules, ["supply_chain", "login", "components", "injection"]);
  assert.equal(restored.allow_state_changing, true);
  assert.equal(restored.deep_ui_discovery, true);
  assert.equal(restored.device_mode, "emulator");
  assert.equal(restored.api_level, 35);
  assert.equal(readAndroidScanConfig("review-2", options, storage), null);
});

test("an explicit empty module selection is preserved instead of falling back to defaults", () => {
  const storage = memoryStorage();
  writeAndroidScanConfig("review-1", { modules: [] }, options, storage);
  const restored = readAndroidScanConfig("review-1", options, storage);
  assert.deepEqual(restored.modules, []);
});

test("partial updates keep the saved module selection", () => {
  const storage = memoryStorage();
  writeAndroidScanConfig("review-1", { modules: ["supply_chain", "components"] }, options, storage);
  writeAndroidScanConfig("review-1", { allow_state_changing: true, device_mode: "playstore" }, options, storage);
  const restored = readAndroidScanConfig("review-1", options, storage);
  assert.deepEqual(restored.modules, ["supply_chain", "components"]);
  assert.equal(restored.allow_state_changing, true);
  assert.equal(restored.device_mode, "playstore");
});

test("invalid module, device, API and credential values are discarded", () => {
  const normalized = normalizeAndroidScanConfig({
    modules: ["components", "not-a-module", "components"],
    device_mode: "unknown",
    api_level: 99,
    allow_state_changing: "yes",
    deep_ui_discovery: "yes",
    credential_account_ids: ["acct-1", "../bad", "acct-2", "acct-3"],
  }, options);
  assert.deepEqual(normalized, {
    modules: ["components"],
    credential_account_ids: ["acct-1", "acct-2"],
  });
});

test("corrupt storage falls back to no saved configuration", () => {
  const storage = memoryStorage();
  storage.setItem("helioscan.androidScanConfig:review-1", "{not-json");
  assert.equal(readAndroidScanConfig("review-1", options, storage), null);
});
