import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const app = fs.readFileSync(path.join(here, "../src/App.jsx"), "utf8");
const api = fs.readFileSync(path.join(here, "../src/api.js"), "utf8");
const help = fs.readFileSync(path.join(here, "../src/helpContent.js"), "utf8");

test("pseudo-mapping is analyst-only and generated on demand in the APK explorer", () => {
  assert.match(api, /export function generateApkPseudoMapping/);
  assert.match(app, /Generate pseudo-mapping/);
  assert.match(app, /analyst-only navigation hints/i);
  assert.match(app, /never used for findings or validation/i);
  assert.match(app, /Recommended for obfuscated release APKs/);
  assert.match(help, /heuristic Pseudo-map is analyst-only/i);
});
