import test from "node:test";
import assert from "node:assert/strict";
import {
  agentHeadersTimeoutMs,
  agentRequestTimeoutMs,
  agentRetryAttempts,
  isAgentHeadersTimeoutError,
} from "../src/review/agent.js";
import { config } from "../src/config.js";

test("Ollama agent steps use the larger of the scan-speed and Settings timeouts", () => {
  const openai = agentRequestTimeoutMs({ llm: { provider: "openai" }, limits: { llmTimeoutMs: 180000 } });
  assert.equal(openai, 180000);

  const ollama = agentRequestTimeoutMs({ llm: { provider: "ollama" }, limits: { llmTimeoutMs: 180000 } });
  assert.ok(ollama >= 180000);
  assert.ok(ollama >= config.ollamaTimeoutMs);

  const final = agentRequestTimeoutMs({ final: true, llm: { provider: "ollama" }, limits: { agentFinalTimeoutMs: 180000 } });
  assert.ok(final >= config.ollamaTimeoutMs);
});

test("finalization caps headers wait and retries so hung providers fail over faster", () => {
  assert.equal(agentHeadersTimeoutMs({ final: true, timeoutMs: 600000 }), 180000);
  assert.equal(agentHeadersTimeoutMs({ final: true, timeoutMs: 45000 }), 45000);
  assert.equal(agentHeadersTimeoutMs({ final: false, timeoutMs: 600000 }), 600000);
  assert.equal(agentRetryAttempts({ final: true, attempts: 3 }), 2);
  assert.equal(agentRetryAttempts({ final: false, attempts: 3 }), 3);
  assert.equal(
    isAgentHeadersTimeoutError(Object.assign(new Error("fetch failed"), { cause: { code: "UND_ERR_HEADERS_TIMEOUT" } })),
    true,
  );
  assert.equal(isAgentHeadersTimeoutError(new Error("LLM provider returned 500")), false);
});
