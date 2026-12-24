import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { llmRequestHeaders } from "../src/llm.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("llmRequestHeaders sends the provider/broker capability when configured", () => {
  const broker = llmRequestHeaders({ provider: "ollama", apiKey: "broker-capability-token" });
  assert.equal(broker["Content-Type"], "application/json");
  assert.equal(broker.Authorization, "Bearer broker-capability-token");
  const direct = llmRequestHeaders({ provider: "ollama", apiKey: null });
  assert.equal(direct["Content-Type"], "application/json");
  assert.equal(Object.hasOwn(direct, "Authorization"), false);
});

test("every Ollama /api/chat fetch uses the shared header helper", () => {
  const files = [
    "src/review/analyze.js",
    "src/review/agent.js",
    "src/review/attack-paths.js",
    "src/review/opencode.js",
    "src/agent/project-agent.js",
  ];
  for (const file of files) {
    const source = fs.readFileSync(path.join(root, file), "utf8");
    const index = source.indexOf("/api/chat");
    assert.ok(index >= 0, `${file} should contain an Ollama /api/chat call`);
    let offset = index;
    while (offset >= 0) {
      const window = source.slice(offset, offset + 700);
      assert.match(window, /llmRequestHeaders\(llm\)|Authorization/, `${file} must send the broker capability on /api/chat`);
      offset = source.indexOf("/api/chat", offset + 1);
    }
  }
});
