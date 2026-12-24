import assert from "node:assert/strict";
import test from "node:test";
import {
  applyResourcePreset,
  resourceFieldSource,
  resourceInitialValues,
  resourceSavePayload,
  validateResourceForm,
} from "../src/resource-settings-form.js";

const fields = [
  { key: "scan_cpus", label: "Scan CPU", type: "number", min: 0.25, max: 64, step: 0.25, unit: "cores", env_default: 2 },
  { key: "review_concurrency", label: "AI review concurrency", type: "number", integer: true, min: 1, max: 32, step: 1, unit: "jobs", env_default: 1 },
  { key: "scan_network", label: "Scan network", type: "text", env_default: "" },
];
const settings = {
  resources: { scan_cpus: 4 },
  resource_presets: [{ id: "low", label: "Low", values: { scan_cpus: 1, review_concurrency: 1 } }],
  resource_fields: fields,
  resource_sources: { scan_cpus: "override", review_concurrency: "env", scan_network: "env" },
};

test("resource form starts from effective values and applies presets", () => {
  assert.equal(resourceInitialValues(settings).scan_cpus, 4);
  const presetValues = applyResourcePreset(settings, "low", resourceInitialValues(settings));
  assert.equal(presetValues.scan_cpus, 1);
  assert.equal(presetValues.review_concurrency, 1);
});

test("resource form validates ranges and integer fields", () => {
  assert.deepEqual(validateResourceForm(fields, { scan_cpus: "2.5", review_concurrency: "2", scan_network: "bridge" }), {});
  assert.match(validateResourceForm(fields, { scan_cpus: "0", review_concurrency: "1.5" }).scan_cpus, /between/);
  assert.match(validateResourceForm(fields, { scan_cpus: "2", review_concurrency: "1.5" }).review_concurrency, /whole number/);
});

test("resource payload distinguishes presets, custom, and env defaults", () => {
  assert.deepEqual(resourceSavePayload(fields, { scan_cpus: 1, review_concurrency: 1, scan_network: "" }, ""), { resources: null, resource_preset: null });
  const custom = resourceSavePayload(fields, { scan_cpus: 3, review_concurrency: 2, scan_network: "bridge" }, "custom");
  assert.equal(custom.resource_preset, "custom");
  assert.deepEqual(custom.resources, { scan_cpus: 3, review_concurrency: 2, scan_network: "bridge" });
  assert.equal(resourceFieldSource(fields[0], { scan_cpus: 4 }, settings), "override");
  assert.equal(resourceFieldSource(fields[1], { review_concurrency: 1 }, settings), "env");
});
