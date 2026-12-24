import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { sourceExcerptsForFinding } from "../src/review/opencode.js";
import { buildSourceDispositions } from "../src/review/source-dispositions.js";

function workspace() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "helio-disposition-"));
  fs.mkdirSync(path.join(root, "ru", "example"), { recursive: true });
  fs.writeFileSync(
    path.join(root, "ru", "example", "Login.java"),
    Array.from({ length: 120 }, (_, index) => `line ${index + 1}`).join("\n"),
  );
  return root;
}

test("includes a bounded excerpt around the cited decompiled lines", () => {
  const root = workspace();
  try {
    const excerpts = sourceExcerptsForFinding({
      evidence: [{ path: "ru/example/Login.java", line_start: 60, line_end: 62 }],
    }, { sourceRoots: [root] });
    assert.equal(excerpts.length, 1);
    assert.equal(excerpts[0].path, "ru/example/Login.java");
    assert.equal(excerpts[0].line_start, 48);
    assert.equal(excerpts[0].line_end, 74);
    assert.match(excerpts[0].excerpt, /line 60/);
    assert.match(excerpts[0].excerpt, /line 62/);
    assert.doesNotMatch(excerpts[0].excerpt, /line 10\n/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("does not follow evidence paths outside the source roots", () => {
  const root = workspace();
  try {
    const excerpts = sourceExcerptsForFinding({
      evidence: [{ path: "../../etc/passwd", line_start: 1 }],
    }, { sourceRoots: [root] });
    assert.equal(excerpts, undefined);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("skips binary and missing evidence files", () => {
  const root = workspace();
  try {
    fs.writeFileSync(path.join(root, "blob.bin"), "binary");
    const excerpts = sourceExcerptsForFinding({
      evidence: [
        { path: "blob.bin", line_start: 1 },
        { path: "ru/example/Missing.java", line_start: 1 },
      ],
    }, { sourceRoots: [root] });
    assert.equal(excerpts, undefined);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("does not confirm build-property key derivation from unrelated snippets", () => {
  const finding = { id: "FN-23", title: "Build properties co-occur with key derivation APIs" };
  const pack = {
    snippets: [
      { path: "yf/b.java", line_start: 96, line_end: 106, code: "Cipher.getInstance(\"AES\")" },
      { path: "other/BuildUse.java", line_start: 1, line_end: 5, code: "String model = Build.MODEL;" },
    ],
  };
  assert.equal(buildSourceDispositions([finding], { "FN-23": pack }).length, 0);
});

test("confirms build-property derivation only when the same snippet derives key material", () => {
  const finding = { id: "FN-23", title: "Build properties co-occur with key derivation APIs" };
  const pack = {
    snippets: [
      { path: "a/Derive.java", line_start: 1, line_end: 12, code: "String model = Build.MODEL; SecretKeySpec key = new SecretKeySpec(model.getBytes(), \"AES\");" },
    ],
  };
  const result = buildSourceDispositions([finding], { "FN-23": pack });
  assert.equal(result.length, 1);
  assert.equal(result[0].verdict, "confirmed");
});
