import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-settings-"));
process.env.DATA_DIR = dataDir;
process.env.WORKSPACES_DIR = path.join(dataDir, "workspaces");
process.env.DATABASE_URL = "";
process.env.OLLAMA_AGENT_LOOP = "false";

const { getGlobalSettings, resolveOllamaAgentLoop, resolveAgentMaxSteps, resolveOllamaTimeoutMs, updateGlobalSettings } = await import("../src/settings.js");

test("Ollama agent loop can be toggled from application settings", () => {
  assert.equal(resolveOllamaAgentLoop(), false);
  updateGlobalSettings({ ollama_agent_loop: true, agent_max_steps: 20, ollama_timeout_seconds: 900 });
  assert.equal(resolveOllamaAgentLoop(), true);
  assert.equal(resolveAgentMaxSteps(), 20);
  assert.equal(resolveOllamaTimeoutMs(), 900000);
  assert.equal(getGlobalSettings().effective_ollama_agent_loop, true);
  assert.equal(getGlobalSettings().effective_agent_max_steps, 20);
  updateGlobalSettings({ ollama_agent_loop: false, agent_max_steps: 0, ollama_timeout_seconds: 600 });
  assert.equal(resolveOllamaAgentLoop(), false);
  assert.equal(resolveAgentMaxSteps(), 0);
  assert.equal(resolveOllamaTimeoutMs(), 600000);
});

test("Ollama agent loop rejects non-boolean values", () => {
  assert.throws(() => updateGlobalSettings({ ollama_agent_loop: "yes" }), /must be true or false/i);
  assert.throws(() => updateGlobalSettings({ agent_max_steps: 101 }), /0 to 100/i);
  assert.throws(() => updateGlobalSettings({ agent_max_steps: 1.5 }), /0 to 100/i);
  assert.throws(() => updateGlobalSettings({ ollama_timeout_seconds: 0 }), /30 to 3600/i);
  assert.throws(() => updateGlobalSettings({ ollama_timeout_seconds: 10 }), /30 to 3600/i);
  assert.throws(() => updateGlobalSettings({ ollama_timeout_seconds: 4000 }), /30 to 3600/i);
});

test("external ADB settings are stored without .env changes", () => {
  updateGlobalSettings({ external_adb_server: "host.docker.internal:5037", external_serial: "emulator-5554" });
  const settings = getGlobalSettings();
  assert.equal(settings.external_adb_server, "host.docker.internal:5037");
  assert.equal(settings.external_serial, "emulator-5554");
  updateGlobalSettings({ external_adb_server: "192.168.1.46", external_serial: "" });
  assert.equal(getGlobalSettings().external_adb_server, "192.168.1.46:5037");
  assert.equal(getGlobalSettings().external_serial, "");
  assert.throws(() => updateGlobalSettings({ external_adb_server: "not a host" }), /host and port/i);
});
