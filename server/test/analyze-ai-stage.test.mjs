import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const reviewKitDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "review-kit");

function aiDocument() {
  return {
    findings: [{
      id: "FN-01",
      severity: "medium",
      category: "security",
      title: "Caller-controlled input reaches eval",
      impact: "An attacker who controls the argument can execute arbitrary JavaScript.",
      recommendation: "Replace eval with a fixed dispatch table.",
      effort: "S",
      owner: "app.js",
      verification: "Unit test with a hostile argument.",
      confidence: "high",
      status: "needs_validation",
      evidence: [{ path: "app.js", line_start: 2, line_end: 2, excerpt: "export function run() { return eval(x); }", claim: "eval receives x." }],
    }],
    summary: {
      release_recommendation: "conditional",
      title: "Mock review",
      subtitle: "Mock subtitle for the AI stage test",
      bottom_line: "The mock AI document reached the report.",
      narrative: "This document exists to exercise the AI stage and its scrub call.",
      top_actions: ["Replace eval."],
    },
  };
}

function mockProvider(server, calls = []) {
  return http.createServer((req, res) => {
    if (req.method !== "POST" || req.url !== "/api/chat") {
      res.writeHead(404);
      res.end();
      return;
    }
    let body = "";
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => {
      calls.push({ url: req.url, authorization: req.headers.authorization || null });
      let streaming = false;
      try { streaming = JSON.parse(body).stream === true; } catch { streaming = false; }
      const content = JSON.stringify(aiDocument());
      if (streaming) {
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        res.write(`${JSON.stringify({ message: { content }, done: false })}\n`);
        res.end(`${JSON.stringify({ done: true, prompt_eval_count: 10, eval_count: 20 })}\n`);
      } else {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ message: { role: "assistant", content }, prompt_eval_count: 10, eval_count: 20 }));
      }
    });
  });
}

async function runPipeline({ ai, enrich, agentMaxSteps, apiKey = null, calls = [] }) {
  process.env.REVIEW_KIT_DIR = reviewKitDir;
  process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "ai-stage-data-"));
  const { analyzeRepository } = await import("../src/review/analyze.js");
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "ai-stage-repo-"));
  const reviewDir = fs.mkdtempSync(path.join(os.tmpdir(), "ai-stage-review-"));
  fs.writeFileSync(path.join(repo, "app.js"), "const x = process.argv[2];\nexport function run() { return eval(x); }\n");
  const server = mockProvider(null, calls);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  try {
    const document = await analyzeRepository({
      repo,
      aiRepo: repo,
      context: {
        app_name: "Mock",
        stack: "Node.js",
        stats: {},
        files: [{ path: "app.js" }],
        project: "Mock",
        apk: { package: "com.example.mock" },
      },
      reviewDir,
      enrich,
      requestedReviewMode: "ai",
      limits: { ai, llmTimeoutMs: 15000, dispositionMaxFindings: 1, enrichRepair: false, enrichRepairMax: 0, agentMaxSteps },
      llm: {
        provider: "ollama",
        baseUrl: `http://127.0.0.1:${port}`,
        model: "mock",
        label: "Mock",
        ...(apiKey ? { apiKey } : {}),
      },
      onEvent: () => {},
    });
    assert.ok(Array.isArray(document.findings));
    assert.ok(document.findings.some((finding) => /eval/i.test(finding.title)), "the AI finding should be present");
    return document;
  } finally {
    server.close();
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(reviewDir, { recursive: true, force: true });
    fs.rmSync(process.env.DATA_DIR, { recursive: true, force: true });
  }
}

test("single-pass AI document with APK context and enrichment reaches the report", async () => {
  const document = await runPipeline({ ai: "single-pass", enrich: true, agentMaxSteps: 0 });
  assert.ok(document.findings.length >= 1);
});

test("agent AI document with a step cap reaches the report", async () => {
  const document = await runPipeline({ ai: "agent", enrich: false, agentMaxSteps: 2 });
  assert.ok(document.findings.length >= 1);
});

test("Ollama single-pass sends the broker capability Authorization header", async () => {
  const calls = [];
  await runPipeline({
    ai: "single-pass",
    enrich: false,
    agentMaxSteps: 0,
    apiKey: "broker-capability-token",
    calls,
  });
  assert.ok(calls.length > 0);
  for (const call of calls) {
    assert.equal(call.url, "/api/chat");
    assert.equal(call.authorization, "Bearer broker-capability-token");
  }
});
