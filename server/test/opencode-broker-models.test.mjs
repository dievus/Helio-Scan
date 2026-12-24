import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-opencode-broker-"));
const repo = path.join(root, "repo");
const bin = path.join(root, "fake-opencode");
const bootstrapPath = path.join(root, "bootstrap.json");

fs.mkdirSync(repo, { recursive: true });
fs.mkdirSync(path.join(root, ".config"), { recursive: true });
fs.writeFileSync(bootstrapPath, `${JSON.stringify({
  llm: { available: { opencode: true } },
  broker: { public_key: "unused" },
  model_catalog: {
    models: [
      { id: "opencode/deepseek-v4.1-flash-free", provider: "opencode", name: "deepseek-v4.1-flash-free" },
      { id: "opencode/deepseek-v4.1-flash", provider: "opencode", name: "deepseek-v4.1-flash" },
      { id: "opencode-go/deepseek-v4.1-flash", provider: "opencode-go", name: "deepseek-v4.1-flash" },
    ],
    fetched_at: new Date().toISOString(),
    stale: false,
  },
}, null, 2)}\n`, "utf8");
fs.writeFileSync(bin, `#!/usr/bin/env node
const fs = require("fs");
if (process.argv[2] === "models") {
  // Simulate an unauthenticated review container that only sees free models.
  console.log("opencode/big-pickle");
  console.log("opencode/deepseek-v4.1-flash-free");
  process.exit(0);
}
const modelIndex = process.argv.indexOf("--model");
const model = modelIndex >= 0 ? process.argv[modelIndex + 1] : "";
fs.readFileSync(0, "utf8");
console.log(JSON.stringify({ type: "text", part: { text: JSON.stringify({
  metadata: { repository: "fixture", model },
  summary: { text: "ok" },
  findings: [],
}) } }));
`, "utf8");
fs.chmodSync(bin, 0o755);

process.env.DATA_DIR = path.join(root, "data");
process.env.WORKSPACES_DIR = path.join(root, "workspaces");
process.env.OPENCODE_BIN = bin;
process.env.HOME = path.join(root, "home");
process.env.XDG_CONFIG_HOME = path.join(root, ".config");
process.env.XDG_DATA_HOME = path.join(root, ".local", "share");
process.env.XDG_STATE_HOME = path.join(root, ".local", "state");
process.env.XDG_CACHE_HOME = path.join(root, ".cache");
process.env.REVIEW_ID = "broker-model-fixture";
process.env.REVIEW_BROKER_URL = "http://127.0.0.1:9";
process.env.REVIEW_BROKER_TOKEN = "broker-capability-token";
process.env.REVIEW_BOOTSTRAP_PATH = bootstrapPath;
fs.mkdirSync(process.env.HOME, { recursive: true });

const { runOpenCodeJsonPrompt } = await import("../src/review/opencode.js");

test("broker model catalog authorizes paid OpenCode models in the review container", async () => {
  const result = await runOpenCodeJsonPrompt({
    repo,
    prompt: "Inspect the fixture.",
    title: "Broker model catalog fixture",
    model: "opencode/deepseek-v4.1-flash",
    timeoutMs: 30000,
  });
  assert.equal(result.document.metadata.model, "opencode/deepseek-v4.1-flash");
  const configPath = path.join(process.env.XDG_CONFIG_HOME, "opencode", "opencode.json");
  const config = JSON.parse(fs.readFileSync(configPath, "utf8"));
  assert.equal(config.providers.opencode.settings.baseURL, "http://127.0.0.1:9/v1/reviews/broker-model-fixture/llm/opencode");
  fs.rmSync(root, { recursive: true, force: true });
});
