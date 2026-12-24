import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-opencode-coverage-"));
const repo = path.join(root, "repo");
const bin = path.join(root, "fake-opencode");
process.env.DATA_DIR = path.join(root, "data");
process.env.WORKSPACES_DIR = path.join(root, "workspaces");
process.env.OPENCODE_BIN = bin;

fs.mkdirSync(repo, { recursive: true });
fs.writeFileSync(path.join(repo, "a.js"), "export const a = 1;\n", "utf8");
fs.writeFileSync(path.join(repo, "b.js"), "export const b = 2;\n", "utf8");
fs.writeFileSync(bin, `#!/usr/bin/env node
const fs = require("fs");
if (process.argv[2] === "models") {
  console.log("opencode/test-model");
  console.log("opencode/deepseek-v4.1-flash");
  process.exit(0);
}
const prompt = fs.readFileSync(0, "utf8");
const continuation = /COVERAGE CONTINUATION (?:PASS|PHASE)/.test(prompt);
const target = continuation ? "b.js" : "a.js";
console.log(JSON.stringify({ type: "step_start" }));
console.log(JSON.stringify({ type: "tool_use", part: { id: "tool-" + target, tool: "read", state: { input: { path: target } } } }));
console.log(JSON.stringify({ type: "step_finish", part: { tokens: { input: 1000, output: 500 }, cost: 0 } }));
const finding = continuation
  ? { title: "Second issue", severity: "low", evidence: [{ path: "b.js", line_start: 1, claim: "b" }] }
  : { title: "First issue", severity: "high", evidence: [{ path: "a.js", line_start: 1, claim: "a" }] };
console.log(JSON.stringify({
  type: "text",
  part: { text: "<helioscan-finding>" + JSON.stringify(finding) + "</helioscan-finding>" },
}));
console.log(JSON.stringify({
  type: "text",
  part: { text: JSON.stringify({ metadata: { repository: "fixture" }, summary: {}, findings: [finding] }) },
}));
`, { encoding: "utf8" });
fs.chmodSync(bin, 0o755);

const { buildDispositionPrompt, mergeOpenCodeContinuation, runOpenCodeJsonPrompt, runOpenCodeReview } = await import("../src/review/opencode.js");

test("continuation merge keeps unique findings and metadata", () => {
  const base = {
    metadata: { repository: "fixture", continuation_passes: 0 },
    summary: { text: "base" },
    findings: [{ title: "A", severity: "high", evidence: [{ path: "a.js", line_start: 1 }] }],
  };
  const extra = {
    metadata: { repository: "fixture" },
    summary: { text: "extra" },
    findings: [
      { title: "A", severity: "high", evidence: [{ path: "a.js", line_start: 1 }] },
      { title: "B", severity: "low", evidence: [{ path: "b.js", line_start: 2 }] },
    ],
  };
  const merged = mergeOpenCodeContinuation(base, extra);
  assert.equal(merged.findings.length, 2);
  assert.equal(merged.metadata.continuation_passes, 1);
  assert.equal(merged.summary.text, "base");
});

test("validation prompt carries bounded tool guidance and supplied source excerpts", () => {
  const prompt = buildDispositionPrompt({ project: "fixture", apk: {} }, [{
    id: "FN-01",
    severity: "high",
    title: "SQL statement uses a non-literal query argument",
    evidence: [{ path: "_decompiled/sources/defpackage/bu4.java", line_start: 722, excerpt: "rawQuery(str, null)" }],
    source_excerpts: [{ path: "_decompiled/sources/defpackage/bu4.java", line_start: 718, line_end: 723, excerpt: "query code" }],
  }], null, { tools: true, toolBudget: 7 });
  assert.match(prompt, /Use at most 7 read\/search tool calls total for this batch/);
  assert.match(prompt, /source_excerpts/);
  assert.match(prompt, /do not explore unrelated bundled SDK code/i);
});

test("unbudgeted OpenCode runs count real tool_use events without an infinite budget", async () => {
  const events = [];
  const result = await runOpenCodeJsonPrompt({
    repo,
    prompt: "Inspect the fixture.",
    title: "Tool event fixture",
    model: "opencode/deepseek-v4.1-flash",
    timeoutMs: 30000,
    onEvent: (event) => events.push(event),
  });
  assert.ok(result.document);
  const finished = events.find((event) => /OpenCode step 1 finished/.test(event.message || ""));
  assert.ok(finished);
  assert.match(finished.message, /1 tool call\(s\) · 1 total tools/);
  assert.doesNotMatch(finished.message, /∞/);
  assert.match(finished.message, /~\$0\.0003/);
});

test("OpenCode deep review continues when the model finalizes before reading every file", async () => {
  const events = [];
  const liveFindings = [];
  let firstLiveEventIndex = -1;
  const result = await runOpenCodeReview({
    repo,
    context: {
      project: "fixture",
      stack: "JavaScript",
      stats: { files_scanned: 2, loc: 2, by_extension: { ".js": 2 } },
      packages: [],
      audits: [],
      sensitive_artifacts: [],
      checks: [],
      review_id: "opencode-coverage-fixture",
    },
    model: "opencode/deepseek-v4.1-flash",
    limits: {
      depth: 4,
      findingTarget: "1-2 findings",
      coverageTarget: 1,
      toolBudget: 10,
      opencodeTimeoutMs: 300000,
    },
    onEvent: (event) => events.push(event),
    onFindings: (batch) => {
      if (firstLiveEventIndex < 0) firstLiveEventIndex = events.length;
      liveFindings.push(...batch);
    },
  });
  assert.ok(liveFindings.some((finding) => finding.title === "First issue"));
  assert.ok(liveFindings.some((finding) => finding.title === "Second issue"));
  const returnedIndex = events.findIndex((event) => /OpenCode returned valid JSON/.test(event.message || ""));
  assert.ok(returnedIndex > firstLiveEventIndex, "incremental findings must be emitted before the final report is returned");
  assert.equal(result.coverage.files_total, 2);
  assert.equal(result.coverage.files_covered, 2);
  assert.equal(result.coverage.percent, 100);
  assert.equal(result.document.findings.length, 2);
  assert.equal(result.document.metadata.continuation_passes, 1);
  assert.ok(events.some((event) => /OpenCode coverage target: 100% of 2 reviewable file\(s\)/i.test(event.message)));
  assert.ok(events.some((event) => /OpenCode step 1 \(tool budget 10\): started/i.test(event.message)));
  const finished = events.find((event) => /OpenCode step 1 finished/i.test(event.message || ""));
  assert.ok(finished);
  assert.match(finished.message, /1 tool call\(s\) · 1\/10 tools/);
  assert.match(finished.message, /~\$0\.0003/);
  assert.ok(events.some((event) => /COVERAGE CONTINUATION PHASE|bounded phase/i.test(event.message)));
  assert.equal(events.some((event) => /AI coverage unfinished/i.test(event.message)), false);
  fs.rmSync(root, { recursive: true, force: true });
});
