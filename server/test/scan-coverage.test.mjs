import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-coverage-"));
process.env.WORKSPACES_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-coverage-ws-"));

const { baselineFindings, deterministicStaticFindings } = await import("../src/review/analyze.js");
const { scanBufferForSecrets } = await import("../src/secrets/scan.js");

test("pattern scan visits every source file and reports truncation after 200 stored findings", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-coverage-repo-"));
  for (let index = 0; index < 250; index += 1) {
    fs.writeFileSync(path.join(repo, `file-${index}.js`), `eval(userInput${index});\n`);
  }
  fs.writeFileSync(path.join(repo, "notes.md"), "eval(notSource);\n");
  const stats = {};
  const findings = baselineFindings({ stats: { coverage: {} } }, repo, stats);
  assert.equal(stats.files_total, 251);
  assert.equal(stats.files_scanned, 250);
  assert.equal(stats.files_skipped, 1);
  assert.equal(stats.matches, 250);
  assert.equal(findings.length, 200);
  assert.equal(stats.truncated, true);
});

test("deterministic findings attach per-lane scan statistics", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-coverage-repo-"));
  const fakePassword = ["super", "secret", "value", "123"].join("");
  fs.writeFileSync(path.join(repo, "app.js"), `const password = "${fakePassword}";\n`);
  const context = { stats: { coverage: {} }, sensitive_artifacts: [] };
  deterministicStaticFindings({ context, repo, limits: {} });
  assert.ok(context.deterministic_scan.secret_scan.files_scanned >= 1);
  assert.ok(context.deterministic_scan.pattern_scan.files_scanned >= 1);
  assert.ok(context.deterministic_scan.secret_scan.matches >= 1);
});


test("scans text and binary sensitive buffers without retaining raw values in findings", () => {
  const raw = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
  const text = scanBufferForSecrets(Buffer.from(`AWS_ACCESS_KEY_ID=${raw}\n`), ".env");
  assert.equal(text.binary, false);
  assert.ok(text.hits.some((hit) => hit.kind === "aws-access-key"));
  assert.ok(text.hits.every((hit) => !hit.preview.includes(raw)));

  const binary = Buffer.concat([Buffer.from([0, 1, 2]), Buffer.from(`token=${raw}\n`)]);
  const binaryScan = scanBufferForSecrets(binary, "database.db");
  assert.equal(binaryScan.binary, true);
  assert.ok(binaryScan.hits.length >= 1);

  const context = {
    stats: { coverage: {} },
    sensitive_artifacts: [{ path: ".env", size: 40 }],
    sensitive_scan: [{
      path: ".env",
      size: 40,
      scanned: true,
      hits: [{ kind: "aws-access-key", confidence: "high", line: 1, preview: "AKIA************MPLE" }],
    }],
  };
  const findings = deterministicStaticFindings({ context, repo: fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-sensitive-")), limits: {} });
  assert.ok(findings.some((finding) => finding.source === "sensitive-file-scan"));
  assert.equal(JSON.stringify(findings).includes(raw), false);
});


test("scans documentation and lockfiles for secrets instead of skipping them", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-secret-docs-"));
  const raw = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
  fs.writeFileSync(path.join(repo, "README.md"), `Example key: ${raw}\n`);
  const context = { stats: { coverage: {} }, sensitive_artifacts: [], sensitive_scan: [] };
  const findings = deterministicStaticFindings({ context, repo, limits: {} });
  assert.ok(findings.some((finding) => finding.source === "secret-scan" && /aws-access-key/.test(finding.title)));
  assert.equal(JSON.stringify(findings).includes(raw), false);
});
