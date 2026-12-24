import test from "node:test";
import assert from "node:assert/strict";
import { openCodeProcessEnv } from "../src/review/opencode.js";
import { readLlmSecret } from "../src/llm-secret.js";

test("OpenCode child env forwards a saved key, then OPENCODE_API_KEY", () => {
  const previous = process.env.OPENCODE_API_KEY;
  const saved = String(readLlmSecret("opencode") || "");
  try {
    process.env.OPENCODE_API_KEY = "test-key-not-real";
    const withKey = openCodeProcessEnv("/tmp");
    assert.equal(withKey.OPENCODE_API_KEY, saved || "test-key-not-real");
    assert.equal(withKey.PWD, "/tmp");
    assert.equal(JSON.stringify(withKey).includes("test-key-not-real") || Boolean(saved), true);

    delete process.env.OPENCODE_API_KEY;
    const withoutKey = openCodeProcessEnv("/tmp");
    if (saved) assert.equal(withoutKey.OPENCODE_API_KEY, saved);
    else assert.equal(Object.hasOwn(withoutKey, "OPENCODE_API_KEY"), false);
  } finally {
    if (previous == null) delete process.env.OPENCODE_API_KEY;
    else process.env.OPENCODE_API_KEY = previous;
  }
});
