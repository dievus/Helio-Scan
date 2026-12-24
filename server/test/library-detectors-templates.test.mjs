import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { detectorAutoActivation, evaluateDetector, templateForClass } from "../src/library-detectors.js";

const here = path.dirname(fileURLToPath(import.meta.url));

test("expands safe templates for cors, debug, and weak crypto families", () => {
  assert.equal(templateForClass({ family: "web.cors", title: "Permissive CORS" })?.kind, "regex");
  assert.equal(templateForClass({ family: "config.debug", title: "Debug mode enabled" })?.kind, "regex");
  assert.equal(templateForClass({ family: "crypto.weak", title: "SHA-1 digest" })?.pattern.includes("SHA"), true);
  assert.equal(templateForClass({ family: "crypto.weak", title: "RC4 cipher" })?.kind, "regex");
  assert.equal(templateForClass({ family: "secrets.hardcoded", title: "AWS access key" })?.pattern.includes("AKIA"), true);
  assert.equal(templateForClass({ family: "secrets.hardcoded", title: "Generic API key" }), null);
  assert.equal(templateForClass({ family: "web.injection", title: "SQL injection" }), null);
});

test("exported component still requires a named component", () => {
  assert.equal(templateForClass({ family: "android.exported_component", title: "Exported components" }), null);
  assert.equal(
    templateForClass({ family: "android.exported_component", title: "Exported MainActivity is reachable" })?.component,
    "MainActivity",
  );
});

test("automatic checks activate only when a template matches a known library class", () => {
  assert.equal(detectorAutoActivation({ matches: 0, known: 0 }), false);
  assert.equal(detectorAutoActivation({ matches: 2, known: 0 }), false);
  assert.equal(detectorAutoActivation({ matches: 1, known: 1 }), true);
});

test("library router no longer exposes manual promotion or rebuild endpoints", () => {
  const source = fs.readFileSync(path.join(here, "../src/routes/library.js"), "utf8");
  assert.doesNotMatch(source, /\/rules|\/detectors|\/candidates|\/backfill/);
  assert.doesNotMatch(source, /draftDetector|shadowDetector|setDetectorStatus|listCandidates/);
});

test("source regex checks scan web languages, not only Java", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "helio-library-source-"));
  try {
    fs.writeFileSync(path.join(root, "server.js"), 'res.setHeader("Access-Control-Allow-Origin", "*");\n', "utf8");
    const spec = templateForClass({ family: "web.cors", title: "Permissive CORS" });
    const matches = evaluateDetector(spec, { sourceRoot: root });
    assert.equal(matches.length, 1);
    assert.equal(matches[0].path, "server.js");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
