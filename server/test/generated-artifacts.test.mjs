import assert from "node:assert/strict";
import test from "node:test";

import { isGeneratedArtifactFinding, isGeneratedArtifactPath } from "../src/review/generated-artifacts.js";

test("recognizes scanner-generated APK artifacts", () => {
  assert.equal(isGeneratedArtifactPath("apk-facts/pseudo-mapping.json"), true);
  assert.equal(isGeneratedArtifactPath("apk-facts/unmangled-report.md"), true);
  assert.equal(isGeneratedArtifactPath("apk-facts/binary.json"), true);
  assert.equal(isGeneratedArtifactPath("_decompiled/unmangled/report.md"), true);
  assert.equal(isGeneratedArtifactPath("apk-facts/AndroidManifest.xml"), false);
  assert.equal(isGeneratedArtifactPath("_decompiled/sources/Example.java"), false);
});

test("drops findings about scanner artifacts but keeps shipped-code findings", () => {
  const noise = [
    {
      title: "Large APK Pseudo-Mapping File",
      evidence: [{ path: "apk-facts/pseudo-mapping.json", line_start: 1, excerpt: "{" }],
    },
    {
      title: "Large APK Binary File",
      evidence: [{ path: "apk-facts/binary.json", line_start: 1, excerpt: "{" }],
    },
    {
      title: "Pseudo-Mapped Class Names in Source",
      evidence: [{ path: "apk-facts/unmangled-report.md", line_start: 1, excerpt: "class A -> Auth" }],
    },
  ];
  for (const finding of noise) assert.equal(isGeneratedArtifactFinding(finding), true, finding.title);

  const real = {
    title: "Exported activity accepts external intents",
    evidence: [
      { path: "apk-facts/AndroidManifest.xml", line_start: 12, excerpt: "android:exported=\"true\"" },
      { path: "apk-facts/unmangled-report.md", line_start: 1, excerpt: "class A -> Auth" },
    ],
  };
  assert.equal(isGeneratedArtifactFinding(real), false);
});
