import test from "node:test";
import assert from "node:assert/strict";
import { runLlmDisposition } from "../src/review/opencode.js";

test("non-OpenCode disposition uses the selected Ollama chat endpoint", async () => {
  const calls = [];
  const originalFetch = global.fetch;
  global.fetch = async (url, options) => {
    calls.push({ url: String(url), body: JSON.parse(options.body), authorization: options.headers?.Authorization || options.headers?.authorization || null });
    return {
      ok: true,
      status: 200,
      json: async () => ({
        message: {
          content: JSON.stringify({
            dispositions: [{
              id: "HI-01",
              verdict: "needs_validation",
              confidence: "low",
              basis: "insufficient_evidence",
              reason: "The supplied evidence is insufficient.",
              supporting_evidence: [],
              counterevidence: [],
            }],
          }),
        },
        prompt_eval_count: 12,
        eval_count: 4,
      }),
    };
  };
  try {
    const result = await runLlmDisposition({
      llm: {
        provider: "ollama",
        label: "Ollama",
        model: "qwen2.5-coder:7b",
        baseUrl: "http://127.0.0.1:11434",
        apiKey: "broker-capability-token",
      },
      context: { project: "test", stack: "Node.js", stats: {} },
      findings: [{
        id: "HI-01",
        severity: "high",
        category: "security",
        title: "Test finding",
        impact: "Test impact.",
        recommendation: "Fix it.",
        status: "needs_validation",
        confidence: "medium",
        evidence: [{ path: "src/app.js", line_start: 1, line_end: 1, excerpt: "const x = 1;", claim: "Test." }],
      }],
      limits: { dispositionTimeoutMs: 30000 },
    });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, "http://127.0.0.1:11434/api/chat");
    assert.equal(calls[0].body.model, "qwen2.5-coder:7b");
    assert.equal(calls[0].authorization, "Bearer broker-capability-token");
    assert.match(calls[0].body.messages[1].content, /not available through tools/);
    assert.equal(result.dispositions.length, 1);
    assert.equal(result.dispositions[0].id, "HI-01");
    assert.equal(result.usage.total_tokens, 16);
  } finally {
    global.fetch = originalFetch;
  }
});
