import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { APK_VALUE_THRESHOLD, reviewableFiles, summarizeValueAudit } from "../src/review/coverage.js";

function write(repo, relative, text = "class X {}\n") {
  const file = path.join(repo, ...relative.split("/"));
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text, "utf8");
}

test("APK files receive value indicators and reasons", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-value-coverage-"));
  write(repo, "apk-facts/AndroidManifest.xml", "<manifest/>\n");
  write(repo, "apk-facts/apk-facts.json", "{}\n");
  write(repo, "apk-facts/res/values/strings.xml", "<resources/>\n");
  write(repo, "_decompiled/sources/com/example/app/MainActivity.java");
  write(repo, "_decompiled/sources/com/example/app/NetworkClient.java", "class NetworkClient { void x(){ new java.net.URL(\"https://x\"); } }\n");
  write(repo, "_decompiled/sources/com/example/app/LowHelper.java");
  write(repo, "_decompiled/sources/defpackage/a.java");
  write(repo, "_decompiled/sources/thirdparty/sdk/WebViewThing.java", "class WebViewThing { void x(){ webView.addJavascriptInterface(o, \"x\"); } }\n");
  const context = {
    apk: {
      package: "com.example.app",
      components: { activities: [{ name: "com.example.app.MainActivity", exported: true }] },
    },
    stats: {},
  };
  const stats = {};
  const rows = reviewableFiles(repo, context, { stats });
  const byPath = new Map(rows.map((row) => [row.path, row]));
  assert.equal(byPath.get("apk-facts/AndroidManifest.xml").valueScore, 100);
  assert.equal(byPath.get("apk-facts/res/values/strings.xml").valueScore, 95);
  assert.equal(byPath.get("_decompiled/sources/com/example/app/MainActivity.java").valueScore, 95);
  assert.match(byPath.get("_decompiled/sources/com/example/app/MainActivity.java").valueReasons.join(" "), /exported component/);
  assert.ok(byPath.get("_decompiled/sources/com/example/app/NetworkClient.java").valueScore >= APK_VALUE_THRESHOLD);
  assert.ok(byPath.get("_decompiled/sources/thirdparty/sdk/WebViewThing.java").valueScore >= APK_VALUE_THRESHOLD);
  assert.equal(byPath.get("_decompiled/sources/com/example/app/LowHelper.java").valueTier, "medium");
  assert.equal(byPath.get("_decompiled/sources/defpackage/a.java").valueTier, "low");
  assert.equal(stats.reviewable_total, 8);
  assert.equal(stats.valuable_count, 6);
  fs.rmSync(repo, { recursive: true, force: true });
});

test("valuable-only coverage includes every high-value file without a fixed cap", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-no-cap-coverage-"));
  write(repo, "apk-facts/AndroidManifest.xml", "<manifest/>\n");
  write(repo, "apk-facts/apk-facts.json", "{}\n");
  write(repo, "apk-facts/res/values/strings.xml", "<resources/>\n");
  for (let index = 0; index < 70; index += 1) {
    write(repo, `_decompiled/sources/com/example/app/RiskNetwork${String(index).padStart(2, "0")}.java`);
  }
  for (let index = 0; index < 5; index += 1) {
    write(repo, `_decompiled/sources/defpackage/helper${index}.java`);
  }
  const context = { apk: { package: "com.example.app", components: {} }, stats: {} };
  const stats = {};
  const rows = reviewableFiles(repo, context, { valuableOnly: true, stats });
  assert.equal(rows.length, 73);
  assert.ok(rows.length > 60);
  assert.equal(stats.prioritized, true);
  assert.equal(stats.reviewable_total, 78);
  assert.equal(stats.valuable_count, 73);
  assert.equal(stats.valuable_threshold, APK_VALUE_THRESHOLD);
  assert.ok(rows.every((row) => row.valuable === true));
  fs.rmSync(repo, { recursive: true, force: true });
});

test("non-APK source coverage is not capped or marked valuable-only", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "helioscan-source-coverage-"));
  for (const name of ["a.js", "b.js", "c.js"]) write(repo, name, "const x = 1;\n");
  const stats = {};
  const rows = reviewableFiles(repo, { stats: { by_extension: { ".js": 3 } } }, { stats });
  assert.equal(rows.length, 3);
  assert.equal(stats.prioritized, false);
  assert.equal(stats.reviewable_total, 3);
  fs.rmSync(repo, { recursive: true, force: true });
});


test("value audit measures findings that cite files below the threshold", () => {
  const coverage = {
    valuable_threshold: 70,
    value_candidates: [
      { path: "apk-facts/AndroidManifest.xml", valueScore: 100, valueTier: "high", valueReasons: ["APK manifest/facts"], valuable: true },
      { path: "_decompiled/sources/defpackage/helper.java", valueScore: 20, valueTier: "low", valueReasons: ["obfuscated/helper class"], valuable: false },
    ],
  };
  const findings = [
    { id: "FN-01", title: "Manifest issue", evidence: [{ path: "apk-facts/AndroidManifest.xml", line_start: 1 }] },
    { id: "FN-02", title: "Helper issue", evidence: [{ path: "_decompiled/sources/defpackage/helper.java", line_start: 4 }] },
  ];
  const audit = summarizeValueAudit(coverage, findings);
  assert.equal(audit.total_findings, 2);
  assert.equal(audit.findings_on_valuable_files, 1);
  assert.equal(audit.findings_on_excluded_files, 1);
  assert.equal(audit.excluded_finding_paths[0].path, "_decompiled/sources/defpackage/helper.java");
  assert.equal(audit.excluded_finding_paths[0].valueScore, 20);
  assert.equal(coverage.value_candidates[0].finding_hits, 1);
  assert.equal(coverage.value_candidates[1].finding_hits, 1);
});
