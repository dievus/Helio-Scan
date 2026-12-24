import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-resource-settings-"));
process.env.WORKSPACES_DIR = path.join(process.env.DATA_DIR, "workspaces");
process.env.DATABASE_URL = "";

const {
  effectiveResources,
  mergeResourceOverrides,
  resourceDefaults,
  resourcePresetById,
  resourcePresetCatalog,
  sanitizeResourceOverrides,
} = await import("../src/resource-settings.js");
const { getGlobalSettings, getResourceSettings, updateGlobalSettings } = await import("../src/settings.js");

test("resource presets expose validated low, balanced, and high profiles", () => {
  const presets = resourcePresetCatalog();
  assert.deepEqual(presets.map((item) => item.id), ["low", "balanced", "high"]);
  for (const preset of presets) {
    const cleaned = sanitizeResourceOverrides(preset.values, { strict: true });
    assert.deepEqual(cleaned, preset.values);
  }
  assert.equal(resourcePresetById("balanced").values.scan_memory_mb, 2048);
  assert.equal(resourcePresetById("nope"), null);
});

test("resource overrides validate ranges and fall back to environment defaults", () => {
  const defaults = resourceDefaults();
  const overrides = mergeResourceOverrides({}, { scan_cpus: 4, scan_memory_mb: 8192, scan_network: "" }, { strict: true });
  assert.equal(overrides.scan_cpus, 4);
  assert.equal(overrides.scan_memory_mb, 8192);
  assert.equal(effectiveResources(overrides).scan_cpus, 4);
  assert.equal(effectiveResources(overrides).apk_scan_cpus, defaults.apk_scan_cpus);
  assert.throws(() => mergeResourceOverrides({}, { scan_cpus: 0 }, { strict: true }), /between 0.25 and 64/);
  assert.throws(() => mergeResourceOverrides({}, { review_concurrency: 1.5 }, { strict: true }), /whole number/);
});

test("global settings save presets, custom overrides, and reset to env defaults", () => {
  updateGlobalSettings({ resource_preset: "high" }, null);
  let settings = getGlobalSettings();
  assert.equal(settings.resource_preset, "high");
  assert.equal(settings.resources.review_concurrency, 2);
  assert.equal(settings.resources.scan_memory_mb, 8192);
  assert.equal(getResourceSettings().apk_scan_cpus, 6);

  updateGlobalSettings({ resource_preset: "custom", resources: { scan_cpus: 3, android_warm_pool_size: 0 } }, null);
  settings = getGlobalSettings();
  assert.equal(settings.resource_preset, "custom");
  assert.equal(settings.resources.scan_cpus, 3);
  assert.equal(settings.resources.review_concurrency, 1);
  assert.equal(settings.resource_sources.scan_cpus, "override");
  assert.equal(settings.resource_sources.apk_scan_cpus, "env");

  updateGlobalSettings({ resource_preset: null, resources: null }, null);
  settings = getGlobalSettings();
  assert.equal(settings.resource_preset, null);
  assert.deepEqual(settings.resource_overrides, {});
  assert.equal(settings.resources.scan_cpus, resourceDefaults().scan_cpus);
});
