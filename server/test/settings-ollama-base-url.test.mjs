import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-settings-ollama-url-"));
process.env.WORKSPACES_DIR = path.join(process.env.DATA_DIR, "workspaces");
process.env.DATABASE_URL = "";

const { updateGlobalSettings } = await import("../src/settings.js");

test("Ollama settings accept loopback, localhost, and Docker host base URLs", () => {
  for (const baseUrl of ["http://localhost:11434", "http://127.0.0.1:11434", "http://host.docker.internal:11434"]) {
    assert.doesNotThrow(() => updateGlobalSettings({
      provider_config: { ollama: { base_url: baseUrl, model: "qwen3.5-9b-abliterated:latest" } },
    }, null), baseUrl);
  }
});

test("Ollama settings still reject cloud metadata hosts", () => {
  for (const baseUrl of ["http://169.254.169.254", "http://metadata.google.internal", "http://100.100.100.200"]) {
    assert.throws(() => updateGlobalSettings({
      provider_config: { ollama: { base_url: baseUrl } },
    }, null), /metadata|link-local|private|loopback|internal/i, baseUrl);
  }
});

test("hosted providers still reject loopback base URLs", () => {
  assert.throws(() => updateGlobalSettings({
    provider_config: { openai: { base_url: "http://127.0.0.1:8000/v1" } },
  }, null), /private|loopback|link-local|internal/i);
});
