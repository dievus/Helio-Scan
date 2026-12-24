import test from "node:test";
import assert from "node:assert/strict";
import { normalizeOllamaMessage } from "../src/review/agent.js";

test("normalizes Ollama content-shaped tool calls", () => {
  const message = normalizeOllamaMessage({
    role: "assistant",
    content: '{"name":"read_file","arguments":{"path":"src/config.js"}}',
  });
  assert.equal(message.tool_calls.length, 1);
  assert.equal(message.tool_calls[0].function.name, "read_file");
  assert.equal(message.tool_calls[0].function.arguments, '{"path":"src/config.js"}');
});

test("normalizes alternate tool/parameters shape", () => {
  const message = normalizeOllamaMessage({
    role: "assistant",
    content: '{"tool":"grep","parameters":{"pattern":"token"}}',
  });
  assert.equal(message.tool_calls[0].function.name, "grep");
  assert.equal(message.tool_calls[0].function.arguments, '{"pattern":"token"}');
});

test("leaves a final findings document unchanged", () => {
  const message = normalizeOllamaMessage({
    role: "assistant",
    content: '{"findings":[{"id":"HI-01","title":"Example"}]}',
  });
  assert.equal(message.tool_calls, undefined);
});

test("keeps native tool_calls untouched", () => {
  const native = [{ id: "x", type: "function", function: { name: "read_file", arguments: "{}" } }];
  const message = normalizeOllamaMessage({ role: "assistant", content: "", tool_calls: native });
  assert.equal(message.tool_calls, native);
});
