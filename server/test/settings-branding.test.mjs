import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-settings-branding-"));
process.env.WORKSPACES_DIR = path.join(process.env.DATA_DIR, "workspaces");
process.env.DATABASE_URL = "";

const { getGlobalSettings, getPublicBranding, updateGlobalSettings } = await import("../src/settings.js");

test("default branding matches the current Helio Scan workspace branding", () => {
  const branding = getPublicBranding();
  assert.equal(branding.brand_name, "Helio Scan");
  assert.equal(branding.tagline, "AI Powered Mobile Analysis");
  assert.equal(branding.logo_url, "/logo.png");
  assert.equal(branding.primary_color, "#0b6bcb");
  assert.equal(branding.accent_color, "#1f8a4c");
});

test("a local logo path can be saved and an explicit empty logo is preserved", () => {
  updateGlobalSettings({ logo_url: "/logo.png" }, null);
  assert.equal(getGlobalSettings().logo_url, "/logo.png");
  updateGlobalSettings({ logo_url: "" }, null);
  assert.equal(getPublicBranding().logo_url, "");
});
