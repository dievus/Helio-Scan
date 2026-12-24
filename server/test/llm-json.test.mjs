import assert from "node:assert/strict";
import test from "node:test";

import { parseLlmJson, stripLlmWrappers } from "../src/review/llm-json.js";

test("strips think wrappers before parsing JSON", () => {
  const content = `<think>
I should return JSON only.
</think>
{"findings":[{"id":"FN-01","title":"IDOR"}],"ok":true}`;
  assert.equal(stripLlmWrappers(content).startsWith("{"), true);
  const parsed = parseLlmJson(content);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.findings[0].id, "FN-01");
});

test("parses fenced JSON with prose around it", () => {
  const content = `Here is the result:\n\`\`\`json\n{"dispositions":[{"id":"FN-02","status":"confirmed"}]}\n\`\`\`\nThanks.`;
  const parsed = parseLlmJson(content);
  assert.equal(parsed.dispositions[0].status, "confirmed");
});

test("returns null for empty or non-json content", () => {
  assert.equal(parseLlmJson(""), null);
  assert.equal(parseLlmJson("<think>still thinking</think>"), null);
});
