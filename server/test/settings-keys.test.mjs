import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const secret = `settings-key-${crypto.randomBytes(8).toString("hex")}`;
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-settings-keys-"));
process.env.WORKSPACES_DIR = path.join(process.env.DATA_DIR, "workspaces");
process.env.DATABASE_URL = "";
process.env.VAULT_MASTER_KEY = crypto.randomBytes(32).toString("base64");
process.env.XAI_API_KEY = "";
process.env.OPENAI_API_KEY = "";
process.env.OPENCODE_API_KEY = `env-${secret}`;

const { getGlobalSettings, updateGlobalSettings } = await import("../src/settings.js");

test("provider keys save independently and are not returned", () => {
  updateGlobalSettings({
    llm_provider: "opencode",
    llm_api_key_provider: "xai",
    llm_api_key: secret,
  }, null);
  const settings = getGlobalSettings();
  assert.equal(settings.llm_provider, "opencode");
  assert.equal(settings.llm_keys.xai.stored, true);
  assert.equal(settings.llm_keys.xai.environment, false);
  assert.equal(settings.llm_keys.opencode.environment, true);
  assert.equal(settings.llm_keys.openai.configured, false);
  assert.equal(JSON.stringify(settings).includes(secret), false);

  updateGlobalSettings({ llm_api_key_provider: "xai", clear_llm_api_key: true }, null);
  assert.equal(getGlobalSettings().llm_keys.xai.stored, false);
});

test("a provider can be saved without becoming the default", () => {
  updateGlobalSettings({
    llm_provider: "opencode",
    provider_models: { xai: [{ id: "grok-4.7", name: "grok-4.7" }] },
    provider_config: {
      xai: { model: "grok-4.7", base_url: "https://api.x.ai/v1" },
    },
  }, null);
  const settings = getGlobalSettings();
  assert.equal(settings.llm_provider, "opencode");
  assert.equal(settings.provider_config.xai.model, "grok-4.7");
  assert.equal(settings.provider_config.xai.base_url, "https://api.x.ai/v1");
  assert.notEqual(settings.llm_model, "grok-4.7");
});
