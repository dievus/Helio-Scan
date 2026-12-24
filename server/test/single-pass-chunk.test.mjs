import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const reviewKitDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "review-kit");

function findingFor(filePath, content) {
  return {
    severity: "high",
    category: "security",
    title: `Issue in ${filePath}`,
    impact: `A concrete issue exists in ${filePath}.`,
    recommendation: "Fix the issue.",
    effort: "S",
    owner: "app.js",
    verification: "Re-test the issue.",
    confidence: "high",
    status: "needs_validation",
    evidence: [{ path: filePath, line_start: 1, line_end: 1, excerpt: content.trim(), claim: "Source evidence." }],
  };
}

test("single-pass review chunks selected files and merges findings", async () => {
  process.env.REVIEW_KIT_DIR = reviewKitDir;
  process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "chunk-data-"));
  const { analyzeRepository } = await import("../src/review/analyze.js");
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "chunk-repo-"));
  const reviewDir = fs.mkdtempSync(path.join(os.tmpdir(), "chunk-review-"));
  const batchRequests = [];
  for (let index = 1; index <= 5; index += 1) {
    fs.writeFileSync(path.join(repo, `file-${index}.js`), `export const value${index} = "file${index}";\n`);
  }
  const server = http.createServer((req, res) => {
    if (req.method !== "POST" || req.url !== "/api/chat") {
      res.writeHead(404);
      res.end();
      return;
    }
    let body = "";
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => {
      const payload = JSON.parse(body || "{}");
      const user = String(payload?.messages?.find((message) => message.role === "user")?.content || "");
      const batch = /Review batch (\d+)\/(\d+)/.exec(user);
      if (!batch) {
        res.writeHead(200, { "Content-Type": "application/x-ndjson" });
        res.end(`${JSON.stringify({ message: { content: JSON.stringify({ dispositions: [] }) }, done: true })}\n`);
        return;
      }
      batchRequests.push({ index: Number(batch[1]), total: Number(batch[2]), user });
      const files = [...user.matchAll(/### FILE: ([^\n]+)\n```\n([^\n]*)/g)].map((match) => ({ path: match[1].trim(), content: match[2] }));
      const findings = files.map((file) => findingFor(file.path, file.content));
      const content = JSON.stringify({ findings });
      res.writeHead(200, { "Content-Type": "application/x-ndjson" });
      res.write(`${JSON.stringify({ message: { content }, done: false })}\n`);
      res.end(`${JSON.stringify({ done: true, prompt_eval_count: 100, eval_count: 50 })}\n`);
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  try {
    const events = [];
    const document = await analyzeRepository({
      repo,
      aiRepo: repo,
      context: {
        app_name: "Chunked",
        stack: "Node.js",
        stats: { files_scanned: 5, loc: 5 },
        files: [{ path: "file-1.js" }],
        project: "Chunked",
      },
      reviewDir,
      enrich: false,
      requestedReviewMode: "ai",
      limits: {
        ai: "single-pass",
        llmTimeoutMs: 15000,
        llmMaxFiles: 10,
        llmMaxBytes: 100000,
        llmChunkFiles: 2,
        llmChunkBytes: 100000,
        dispositionMaxFindings: 0,
        enrichRepair: false,
        enrichRepairMax: 0,
      },
      llm: { provider: "ollama", providerKey: "ollama", baseUrl: `http://127.0.0.1:${port}`, model: "mock", label: "Mock" },
      onEvent: (event) => events.push(event),
    });
    assert.equal(batchRequests.length, 3);
    assert.deepEqual(batchRequests.map((request) => request.index), [1, 2, 3]);
    assert.ok(batchRequests.every((request) => request.total === 3));
    assert.ok(batchRequests.every((request) => [...request.user.matchAll(/### FILE: /g)].length <= 2));
    assert.ok(batchRequests.every((request) => request.user.length < 30000));
    assert.ok(events.some((event) => /chunking 5 selected file\(s\) into 3 batches/i.test(event.message || "")));
    const liveFindingEvents = events.filter((event) => event.level === "finding" && /^Issue in file-/.test(String(event.finding?.title || "")));
    assert.equal(liveFindingEvents.length, 5);
    assert.ok(events.some((event) => event.level === "info" && /batch 1\/3 returned 2 finding/.test(event.message || "")));
    const aiFindings = document.findings.filter((finding) => /^Issue in file-/.test(finding.title || ""));
    assert.equal(aiFindings.length, 5);
    assert.deepEqual(aiFindings.map((finding) => finding.title).sort(), [
      "Issue in file-1.js",
      "Issue in file-2.js",
      "Issue in file-3.js",
      "Issue in file-4.js",
      "Issue in file-5.js",
    ]);
  } finally {
    server.close();
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(reviewDir, { recursive: true, force: true });
    fs.rmSync(process.env.DATA_DIR, { recursive: true, force: true });
  }
});
