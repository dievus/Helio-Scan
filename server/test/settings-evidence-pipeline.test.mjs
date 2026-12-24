import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-evidence-pipeline-"));
process.env.DATA_DIR = dataDir;
process.env.WORKSPACES_DIR = path.join(dataDir, "workspaces");
process.env.DATABASE_URL = "";

const { findingBackground } = await import("../src/review/background.js");
const { applyFinalQa } = await import("../src/review/final-qa.js");
const { isEvidenceBasedFinding } = await import("../src/review/evidence.js");
const {
  dedupeDocumentEvidence,
  defaultRecommendation,
  relocateDexEvidenceToSource,
  normalizeUnlocatedDexEvidence,
} = await import("../src/review/evidence-source.js");
const { resolveSourceFile, listSourceTree, readSourceFile } = await import("../src/review/source-viewer.js");

test("review evidence links resolve from the review directory and decompiled aliases", () => {
  const reviewId = "r1";
  const reviewRoot = path.join(dataDir, "reviews", reviewId);
  fs.mkdirSync(path.join(reviewRoot, ".review-evidence"), { recursive: true });
  fs.mkdirSync(path.join(reviewRoot, "_decompiled", "sources", "example"), { recursive: true });
  fs.writeFileSync(path.join(reviewRoot, ".review-evidence", "dex-strings.txt"), "classes.dex\t#264\turl\thttps://10.0.2.2/app\n", "utf8");
  fs.writeFileSync(path.join(reviewRoot, "_decompiled", "sources", "example", "Endpoint.java"), "class Endpoint {\n  String host = \"10.0.2.2\";\n}\n", "utf8");
  const review = { id: reviewId };

  const evidence = resolveSourceFile(review, ".review-evidence/dex-strings.txt");
  assert.equal(evidence.root, "review-evidence");
  assert.equal(evidence.path, ".review-evidence/dex-strings.txt");
  const tree = listSourceTree(review, "review-evidence", "");
  assert.equal(tree.entries.some((item) => item.path === ".review-evidence/dex-strings.txt"), true);
  const read = readSourceFile(review, ".review-evidence/dex-strings.txt");
  assert.match(read.text, /10\.0\.2\.2/);

  const java = resolveSourceFile(review, "_decompiled/sources/example/Endpoint.java");
  assert.equal(java.root, "apk-java");
  assert.equal(java.path, "sources/example/Endpoint.java");
  const alias = resolveSourceFile(review, "sources/example/Endpoint.java");
  assert.equal(alias.path, "sources/example/Endpoint.java");
});

test("DEX evidence is deduplicated and relocated to the decompiled source line", () => {
  const reviewRoot = fs.mkdtempSync(path.join(dataDir, "relocate-"));
  fs.mkdirSync(path.join(reviewRoot, "_decompiled", "sources", "sdk", "demo"), { recursive: true });
  fs.mkdirSync(path.join(reviewRoot, ".review-evidence"), { recursive: true });
  fs.writeFileSync(path.join(reviewRoot, ".review-evidence", "dex-strings.txt"), "classes.dex\t#264\turl\thttps://10.0.2.2/app\n", "utf8");
  fs.writeFileSync(path.join(reviewRoot, "_decompiled", "sources", "sdk", "demo", "Endpoint.java"), "package sdk.demo;\nclass Endpoint {\n  String base = \"http://10.0.2.2:8443\";\n}\n", "utf8");
  const duplicate = {
    path: ".review-evidence/dex-strings.txt",
    line_start: 1,
    line_end: 1,
    excerpt: "classes.dex\t#264\turl\thttps://10.0.2.2/app",
    claim: "Evidence reported by the review agent.",
  };
  const document = {
    findings: [{
      id: "FN-03",
      title: "Hardcoded IP Addresses in Dex Strings",
      impact: "The string '10.0.2.2' appears in the Dex strings.",
      recommendation: "Review the cited evidence, apply the appropriate control, and re-test the affected path.",
      evidence: [{ ...duplicate }, { ...duplicate }, { ...duplicate }],
    }],
  };
  assert.equal(dedupeDocumentEvidence(document), 1);
  assert.equal(document.findings[0].evidence.length, 1);
  assert.equal(relocateDexEvidenceToSource(document, reviewRoot, { packageName: "sdk.demo" }), 1);
  const item = document.findings[0].evidence[0];
  assert.equal(item.path, "_decompiled/sources/sdk/demo/Endpoint.java");
  assert.equal(item.line_start, 3);
  assert.match(item.excerpt, /10\.0\.2\.2/);
  assert.equal(item.artifact, undefined);

  const unlocated = { findings: [{ evidence: [{ path: ".review-evidence/dex-strings.txt", line_start: 1, line_end: 1, excerpt: "classes.dex #264" }] }] };
  assert.equal(normalizeUnlocatedDexEvidence(unlocated), 1);
  assert.equal(unlocated.findings[0].evidence[0].path, "classes.dex");
  assert.equal(unlocated.findings[0].evidence[0].artifact, true);
});

test("hardcoded IP findings get IP context and a concrete recommendation", () => {
  const finding = {
    title: "Hardcoded IP Addresses in Dex Strings",
    impact: "The string '10.0.2.2' appears in the Dex strings.",
    evidence: [{ path: ".review-evidence/dex-strings.txt", excerpt: "10.0.2.2" }],
  };
  const background = findingBackground(finding);
  assert.match(background, /hardcoded IP/i);
  assert.equal(/secret material embedded/i.test(background), false);
  assert.match(defaultRecommendation(finding), /hardcoded IP addresses/i);
});

test("decoder metadata artifacts are moved out of the active findings list", () => {
  const finding = {
    id: "FN-31",
    title: "Generic Object Representation in Metadata",
    severity: "medium",
    category: "security",
    status: "confirmed",
    impact: "[object Object] in permission metadata.",
    recommendation: "Fix it.",
    evidence: [{ path: "apk-facts/apk-facts.json", line_start: 1, line_end: 1, excerpt: "{", claim: "Artifact." }],
  };
  applyFinalQa([finding]);
  assert.equal(finding.artifact_noise, true);
  assert.equal(finding.severity, "low");
  assert.equal(isEvidenceBasedFinding(finding), false);
});
