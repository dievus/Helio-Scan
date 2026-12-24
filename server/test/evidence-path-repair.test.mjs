import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-evidence-repair-"));
process.env.WORKSPACES_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-evidence-repair-ws-"));

const { repairEvidencePaths } = await import("../src/review/runner.js");

test("repairs a decompiled basename and fills a missing claim", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "helio-repo-"));
  const source = path.join(repo, "_decompiled", "app-sources", "com", "sample", "mobile", "DeepLinkActivity.java");
  fs.mkdirSync(path.dirname(source), { recursive: true });
  fs.writeFileSync(source, "class DeepLinkActivity {}\n");
  const findingsPath = path.join(repo, "findings.json");
  fs.writeFileSync(findingsPath, JSON.stringify({
    findings: [{
      id: "FN-05",
      title: "DeepLinkActivity loads untrusted URLs",
      evidence: [{ path: "DeepLinkActivity.java", line_start: 1, line_end: 1, excerpt: "" }],
    }],
  }));
  const changed = repairEvidencePaths(findingsPath, repo);
  assert.ok(changed > 0);
  const result = JSON.parse(fs.readFileSync(findingsPath, "utf8"));
  const evidence = result.findings[0].evidence[0];
  assert.equal(evidence.path, "_decompiled/app-sources/com/sample/mobile/DeepLinkActivity.java");
  assert.match(evidence.claim, /DeepLinkActivity|Evidence/i);
  assert.match(evidence.excerpt, /class DeepLinkActivity/);
});

test("marks truly missing evidence as an artifact instead of failing validation", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "helio-repo-missing-"));
  const findingsPath = path.join(repo, "findings.json");
  fs.writeFileSync(findingsPath, JSON.stringify({
    findings: [{
      id: "FN-06",
      title: "Missing source evidence",
      evidence: [{ path: "NotThere.java", line_start: 1, line_end: 1, excerpt: "x" }],
    }],
  }));
  repairEvidencePaths(findingsPath, repo);
  const evidence = JSON.parse(fs.readFileSync(findingsPath, "utf8")).findings[0].evidence[0];
  assert.equal(evidence.artifact, true);
  assert.ok(evidence.claim);
});

test("blank or empty cited lines never invent <source line unavailable>", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "helio-repo-blank-"));
  const source = path.join(repo, "_decompiled", "app-sources", "com", "example", "Blank.java");
  fs.mkdirSync(path.dirname(source), { recursive: true });
  fs.writeFileSync(source, "class Blank {\n\n}\n");
  const findingsPath = path.join(repo, "findings.json");
  fs.writeFileSync(findingsPath, JSON.stringify({
    findings: [{
      id: "FN-07",
      title: "Blank line evidence",
      evidence: [{
        path: "_decompiled/app-sources/com/example/Blank.java",
        line_start: 2,
        line_end: 2,
        excerpt: "made-up excerpt",
        claim: "Blank line",
      }],
    }],
  }));
  repairEvidencePaths(findingsPath, repo);
  const evidence = JSON.parse(fs.readFileSync(findingsPath, "utf8")).findings[0].evidence[0];
  assert.doesNotMatch(String(evidence.excerpt || ""), /<source line unavailable>/i);
  if (evidence.artifact !== true) {
    const text = fs.readFileSync(path.join(repo, evidence.path), "utf8");
    const window = text.split(/\r?\n/).slice(evidence.line_start - 1, evidence.line_end).join("\n");
    assert.ok(window.includes(evidence.excerpt) || evidence.excerpt.includes("class Blank"));
  }
});
