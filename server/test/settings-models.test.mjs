import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-settings-models-"));
process.env.WORKSPACES_DIR = path.join(process.env.DATA_DIR, "workspaces");
process.env.DATABASE_URL = "";

const { loadProviderModels, mergeSettingsModels, normalizeProviderModels } = await import("../src/routes/settings.js");
const { getGlobalSettings, updateGlobalSettings } = await import("../src/settings.js");

test("loads Ollama models from the local /api/tags endpoint", async () => {
  const server = http.createServer((req, res) => {
    if (req.url !== "/api/tags") {
      res.writeHead(404);
      res.end();
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({
      models: [
        { name: "qwen2.5-coder:7b" },
        { name: "deepseek-coder-v2:16b" },
      ],
    }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const result = await loadProviderModels({
      provider: "ollama",
      model: "deepseek-coder-v2:16b",
      baseUrl: `http://127.0.0.1:${server.address().port}`,
      apiKey: "",
    });
    assert.equal(result.ok, true);
    assert.equal(result.model_found, true);
    assert.deepEqual(result.models.map((model) => model.id), ["qwen2.5-coder:7b", "deepseek-coder-v2:16b"]);
  } finally {
    server.close();
  }
});

test("persists provider models for review and project forms", () => {
  updateGlobalSettings({
    provider_models: {
      ollama: [{ id: "qwen2.5-coder:7b", name: "qwen2.5-coder:7b" }],
    },
  }, null);
  const stored = getGlobalSettings();
  assert.equal(stored.provider_models.ollama.length, 1);
  assert.equal(stored.provider_models.ollama[0].id, "qwen2.5-coder:7b");
  assert.equal(stored.provider_models.ollama[0].provider, "ollama");

  // A provider-specific model saved while the provider was left on the .env
  // default must infer Ollama instead of silently falling back to OpenCode.
  updateGlobalSettings({ llm_provider: "", llm_model: "qwen2.5-coder:7b" }, null);
  assert.equal(getGlobalSettings().llm_provider, "ollama");

  // A model from another provider must not survive under Ollama.
  assert.throws(
    () => updateGlobalSettings({ llm_provider: "ollama", llm_model: "opencode-go/deepseek-v4.1-flash" }, null),
    /not available for ollama/,
  );
});

test("platform default provider/model always matches the global review defaults", () => {
  updateGlobalSettings({
    llm_provider: "xai",
    llm_model: "grok-4.6",
    default_model: "opencode/deepseek-v4.1-flash",
    provider_models: { xai: [{ id: "grok-4.6", name: "grok-4.6" }] },
  }, null);
  let settings = getGlobalSettings();
  assert.equal(settings.platform_default_provider, "xai");
  assert.equal(settings.platform_default_model, "grok-4.6");
  assert.notEqual(settings.platform_default_model, settings.effective_model);

  updateGlobalSettings({
    llm_provider: "opencode",
    llm_model: "",
    default_model: "opencode/deepseek-v4.1-flash",
  }, null);
  settings = getGlobalSettings();
  assert.equal(settings.platform_default_provider, "opencode");
  assert.equal(settings.platform_default_model, "opencode/deepseek-v4.1-flash");
});

test("provider model lists reject models owned by another provider", () => {
  updateGlobalSettings({
    provider_models: {
      opencode: ["opencode/deepseek-v4.1-flash", "opencode-go/glm-5.3", "xai/grok-4.7", "qwen3.5:latest"],
      ollama: ["qwen3.5:latest", "opencode-go/glm-5.3", "xai/grok-4.7"],
      xai: ["grok-4.7", "opencode/deepseek-v4.1-flash", "ollama/llama"],
      openai: ["gpt-5", "xai/grok-4.7"],
    },
  }, null);
  const stored = getGlobalSettings();
  const ids = (list) => list.map((model) => model.id);
  assert.deepEqual(ids(stored.provider_models.opencode), ["opencode/deepseek-v4.1-flash", "opencode-go/glm-5.3"]);
  assert.deepEqual(ids(stored.provider_models.ollama), ["qwen3.5:latest"]);
  assert.deepEqual(ids(stored.provider_models.xai), ["grok-4.7"]);
  assert.deepEqual(ids(stored.provider_models.openai), ["gpt-5"]);
});

test("settings model payload keeps canonical providers without duplicates", () => {
  const models = mergeSettingsModels([
    { id: "opencode-go/glm-5.3", provider: "opencode-go", name: "glm-5.3" },
    { id: "opencode/deepseek-v4.1-flash", provider: "opencode", name: "deepseek-v4.1-flash" },
    { id: "xai/grok-4.7", provider: "xai", name: "grok-4.7" },
  ], {
    opencode: [{ id: "opencode-go/glm-5.3" }, { id: "opencode/deepseek-v4.1-flash" }, { id: "xai/grok-4.7" }],
    xai: [{ id: "grok-4.7" }, { id: "grok-4.6" }],
    ollama: [{ id: "qwen3.5:latest" }, { id: "opencode-go/glm-5.3" }],
  });
  assert.equal(new Set(models.map((model) => model.id)).size, models.length);
  assert.equal(models.find((model) => model.id === "opencode-go/glm-5.3").provider, "opencode-go");
  assert.equal(models.find((model) => model.id === "opencode/deepseek-v4.1-flash").provider, "opencode");
  assert.equal(models.some((model) => model.id === "qwen3.5:latest" && model.provider !== "ollama"), false);
});

test("settings provider models replace stale OpenCode entries with the CLI catalog", () => {
  const providerModels = normalizeProviderModels([
    { id: "opencode/deepseek-v4.1-flash", provider: "opencode", name: "deepseek-v4.1-flash" },
    { id: "opencode-go/glm-5.3", provider: "opencode-go", name: "glm-5.3" },
    { id: "xai/grok-4.7", provider: "xai", name: "grok-4.7" },
  ], {
    opencode: [{ id: "opencode/deepseek-v4.1-flash" }, { id: "xai/grok-4.7" }],
    ollama: [{ id: "qwen3.5:latest" }],
    xai: [{ id: "grok-4.7" }],
  });
  assert.deepEqual(providerModels.opencode.map((model) => model.id), [
    "opencode/deepseek-v4.1-flash",
    "opencode-go/glm-5.3",
  ]);
  assert.deepEqual(providerModels.ollama.map((model) => model.id), ["qwen3.5:latest"]);
  assert.deepEqual(providerModels.xai.map((model) => model.id), ["grok-4.7"]);
});

test("OpenCode model loading only returns OpenCode-owned catalog entries", async () => {
  const catalogFile = path.join(process.env.DATA_DIR, "opencode-models.json");
  fs.writeFileSync(catalogFile, JSON.stringify({
    fetched_at: new Date().toISOString(),
    models: [
      { id: "opencode/deepseek-v4.1-flash" },
      { id: "opencode-go/glm-5.3" },
      { id: "xai/grok-4.7" },
    ],
  }), "utf8");
  const result = await loadProviderModels({
    provider: "opencode",
    model: "opencode/deepseek-v4.1-flash",
    baseUrl: "",
    apiKey: "",
  });
  assert.equal(result.ok, true);
  assert.deepEqual(result.models.map((model) => model.id), ["opencode/deepseek-v4.1-flash", "opencode-go/glm-5.3"]);
});
