import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  applyProguardMappingToSources,
  countMappingEntries,
  detectMappingFormat,
  parseProguardClassMap,
} from "../src/review/apk-mapping.js";

test("detects ProGuard, Tiny, and Enigma formats", () => {
  assert.equal(detectMappingFormat("mapping.txt", "com.example.Main -> a:\n"), "proguard");
  assert.equal(detectMappingFormat("app.tiny", "tiny\t2\t0\n"), "tiny");
  assert.equal(detectMappingFormat("map.mapping", "CLASS a/b/C a/b/D\n"), "enigma");
});

test("counts ProGuard mapping entries", () => {
  const text = [
    "# comment",
    "com.example.Main -> a:",
    "    void run() -> a",
    "com.example.Helper -> b:",
  ].join("\n");
  assert.equal(countMappingEntries(text, "proguard"), 3);
  assert.equal(parseProguardClassMap(text).get("a"), "com.example.Main");
});

test("applies ProGuard class renames to decompiled sources", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "apk-map-"));
  try {
    const obfuscated = path.join(root, "a", "a.java");
    fs.mkdirSync(path.dirname(obfuscated), { recursive: true });
    fs.writeFileSync(obfuscated, "package a;\npublic class a {\n  a.a next;\n}\n", "utf8");
    const mapping = "com.example.Main -> a.a:\n";
    const result = applyProguardMappingToSources(root, mapping);
    assert.equal(result.applied, true);
    assert.ok(result.renamed >= 1);
    const restored = path.join(root, "com", "example", "Main.java");
    assert.ok(fs.existsSync(restored));
    const text = fs.readFileSync(restored, "utf8");
    assert.match(text, /com\.example\.Main next/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
