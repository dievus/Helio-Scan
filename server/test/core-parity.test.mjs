import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const coreDir = path.join(repoRoot, "server", "src", "review", "core");
const manifestPath = path.join(repoRoot, "server", "src", "review", "core.sha256");

test("review core matches its parity manifest", () => {
  const expected = new Map(
    fs.readFileSync(manifestPath, "utf8").trim().split("\n").filter(Boolean).map((line) => {
      const [hash, file] = line.trim().split(/\s+/);
      return [file, hash];
    }),
  );
  const files = fs.readdirSync(coreDir).filter((name) => name.endsWith(".js")).sort();
  assert.deepEqual(files, [...expected.keys()].map((file) => path.basename(file)).sort());
  for (const name of files) {
    const file = `server/src/review/core/${name}`;
    const hash = crypto.createHash("sha256").update(fs.readFileSync(path.join(coreDir, name))).digest("hex");
    assert.equal(hash, expected.get(file), `${name} drifted from the parity manifest; run node scripts/check-review-core.mjs`);
  }
});
