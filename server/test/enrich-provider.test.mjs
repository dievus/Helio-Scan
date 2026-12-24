import test from "node:test";
import assert from "node:assert/strict";
import { runLlmEnrichment } from "../src/review/opencode.js";

test("non-OpenCode remediation repair uses the selected chat endpoint", async () => {
  const calls = [];
  const originalFetch = global.fetch;
  global.fetch = async (url, options) => {
    calls.push({ url: String(url), headers: options.headers, body: JSON.parse(options.body) });
    return {
      ok: true,
      status: 200,
      json: async () => ({
        choices: [{
          message: {
            content: JSON.stringify({
              enrichments: [
                {
                  id: "HI-01",
                  remediation: { kind: "manual", summary: "Stop storing the token in plaintext.", status: "advisory" },
                },
                { id: "OTHER", remediation: { kind: "manual", summary: "Ignore." } },
              ],
            }),
          },
        }],
        usage: { prompt_tokens: 20, completion_tokens: 8, total_tokens: 28 },
      }),
    };
  };
  try {
    const result = await runLlmEnrichment({
      llm: {
        provider: "openai",
        providerKey: "xai",
        label: "xAI Grok",
        model: "grok-4.7",
        baseUrl: "https://example.com",
        apiKey: "test-key",
      },
      context: { project: "sample", stack: "Android", stats: {} },
      findings: [{
        id: "HI-01",
        severity: "high",
        category: "secret",
        title: "Token stored in plaintext",
        impact: "Another app can read the token.",
        recommendation: "Encrypt it.",
        evidence: [{ path: "src/Auth.java", line_start: 10, line_end: 12, excerpt: "prefs.edit().putString(\"token\", token);", claim: "Plaintext." }],
      }],
      limits: { enrichTimeoutMs: 30000 },
    });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, "https://example.com/chat/completions");
    assert.equal(calls[0].headers.Authorization, "Bearer test-key");
    assert.equal(calls[0].body.model, "grok-4.7");
    assert.match(calls[0].body.messages[1].content, /no filesystem tools/);
    assert.equal(result.enrichments.length, 1);
    assert.equal(result.enrichments[0].id, "HI-01");
    assert.equal(result.enrichments[0].remediation.summary, "Stop storing the token in plaintext.");
    assert.equal(result.usage.total_tokens, 28);
  } finally {
    global.fetch = originalFetch;
  }
});
