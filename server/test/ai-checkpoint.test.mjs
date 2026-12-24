import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { loadLlmCheckpoint, saveLlmCheckpoint } from "../src/review/core/ai-checkpoint.js";

test("completed AI findings survive an empty later pass", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ai-checkpoint-"));
  const document = { findings: [{ id: "FN-01", title: "AI finding" }] };
  assert.equal(saveLlmCheckpoint(dir, document), true);
  assert.deepEqual(loadLlmCheckpoint(dir), document);
  assert.equal(saveLlmCheckpoint(dir, { findings: [] }), false);
  assert.equal(loadLlmCheckpoint(dir).findings.length, 1);
  fs.rmSync(dir, { recursive: true, force: true });
});
