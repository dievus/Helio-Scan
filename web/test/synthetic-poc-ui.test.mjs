import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const app = fs.readFileSync(path.join(here, "../src/App.jsx"), "utf8");

test("finding detail hides synthetic placeholder PoCs", () => {
  assert.match(app, /function isSyntheticPoc\(poc\)/);
  assert.match(app, /poc\.synthetic === true/);
  assert.match(app, /selected\.proof_of_concept\?\.title && !isSyntheticPoc\(selected\.proof_of_concept\)/);
});
