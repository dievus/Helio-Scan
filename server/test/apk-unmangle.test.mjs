import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-unmangle-data-"));
process.env.WORKSPACES_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-unmangle-ws-"));
process.env.REVIEW_KIT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../review-kit");

const { readPseudoMapping, runApkPseudoMapping, resolvePseudoMappingSource } = await import("../src/review/apk-unmangle.js");

function obfuscatedReview() {
  const reviewDir = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-unmangle-review-"));
  const source = path.join(reviewDir, "_decompiled", "app-sources", "a");
  fs.mkdirSync(source, { recursive: true });
  for (const name of ["a", "b", "c", "d", "e"]) {
    fs.writeFileSync(path.join(source, `${name}.java`), [
      `package a;`,
      `public class ${name} {`,
      `  public void a() { android.util.Log.d("login", "session token"); }`,
      `}`,
      "",
    ].join("\n"));
  }
  return reviewDir;
}

test("generates heuristic pseudo-mapping for obfuscated app sources", async () => {
  const reviewDir = obfuscatedReview();
  try {
    assert.equal(resolvePseudoMappingSource(reviewDir)?.relative, "_decompiled/app-sources");
    const result = await runApkPseudoMapping({ reviewDir });
    assert.equal(result.status, "generated");
    assert.equal(result.heuristic_only, true);
    assert.equal(result.source, "_decompiled/app-sources");
    assert.equal(result.output_dir, "_decompiled/unmangled");
    assert.ok(result.detection.obfuscated_classes >= 5);
    assert.equal(result.files.report, "_decompiled/unmangled/report.md");
    const out = path.join(reviewDir, "_decompiled", "unmangled");
    for (const name of ["pseudo_mapping.json", "pseudo_mapping.csv", "report.md"]) {
      assert.ok(fs.existsSync(path.join(out, name)), `${name} missing`);
    }
    const mapping = JSON.parse(fs.readFileSync(path.join(out, "pseudo_mapping.json"), "utf8"));
    assert.match(mapping.disclaimer, /NOT the original developer names/i);
    const explorerMapping = readPseudoMapping(reviewDir, { rowLimit: 1 });
    assert.equal(explorerMapping.status, "generated");
    assert.match(explorerMapping.disclaimer, /NOT the original developer names/i);
    assert.ok(Array.isArray(explorerMapping.mappings.classes));
    assert.ok(explorerMapping.totals.classes >= explorerMapping.mappings.classes.length);
    assert.equal(explorerMapping.mappings.classes.length <= 1, true);
    assert.equal(explorerMapping.mappings.methods.length <= 1, true);
    assert.equal(explorerMapping.mappings.fields.length <= 1, true);
    // Inputs are read-only.
    assert.ok(fs.existsSync(path.join(reviewDir, "_decompiled", "app-sources", "a", "a.java")));
  } finally {
    fs.rmSync(reviewDir, { recursive: true, force: true });
  }
});

test("skips pseudo-mapping when a genuine mapping is available", async () => {
  const reviewDir = obfuscatedReview();
  try {
    const generated = await runApkPseudoMapping({ reviewDir });
    assert.equal(generated.status, "generated");
    const result = await runApkPseudoMapping({ reviewDir, mappingFile: "mapping.txt", mappingUploaded: true });
    assert.equal(result.status, "skipped_real_mapping");
    assert.equal(result.output_dir, null);
    assert.equal(fs.existsSync(path.join(reviewDir, "_decompiled", "unmangled")), false);
  } finally {
    fs.rmSync(reviewDir, { recursive: true, force: true });
  }
});

test("skips pseudo-mapping for non-obfuscated app classes", async () => {
  const reviewDir = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-unmangle-clean-"));
  try {
    const source = path.join(reviewDir, "_decompiled", "app-sources", "com", "example");
    fs.mkdirSync(source, { recursive: true });
    for (const name of ["MainActivity", "LoginActivity", "SettingsActivity", "NetworkClient", "DatabaseHelper"]) {
      fs.writeFileSync(path.join(source, `${name}.java`), `package com.example;\npublic class ${name} {}\n`);
    }
    const result = await runApkPseudoMapping({ reviewDir });
    assert.equal(result.status, "skipped_not_obfuscated");
    assert.equal(fs.existsSync(path.join(reviewDir, "_decompiled", "unmangled")), false);
  } finally {
    fs.rmSync(reviewDir, { recursive: true, force: true });
  }
});

test("skips pseudo-mapping when no decompiled sources exist", async () => {
  const reviewDir = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-unmangle-empty-"));
  try {
    const result = await runApkPseudoMapping({ reviewDir });
    assert.equal(result.status, "skipped_no_sources");
    assert.equal(result.output_dir, null);
  } finally {
    fs.rmSync(reviewDir, { recursive: true, force: true });
  }
});

test("pseudo-mapping is on-demand rather than generated during scans", () => {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const runner = fs.readFileSync(path.join(here, "../src/review/runner.js"), "utf8");
  const routes = fs.readFileSync(path.join(here, "../src/routes/reviews.js"), "utf8");
  assert.doesNotMatch(runner, /runApkPseudoMapping/);
  assert.match(routes, /router\.post\("\/:id\/apk\/unmangled"/);
});
