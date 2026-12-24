#!/usr/bin/env node
// Verify the review core matches the committed parity manifest.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const coreDir = path.join(root, "server", "src", "review", "core");
const manifestPath = path.join(root, "server", "src", "review", "core.sha256");
const expected = new Map(
  fs.readFileSync(manifestPath, "utf8").trim().split("\n").filter(Boolean).map((line) => {
    const [hash, file] = line.trim().split(/\s+/);
    return [file, hash];
  }),
);
const files = fs.readdirSync(coreDir).filter((name) => name.endsWith(".js")).sort();
const manifestNames = [...expected.keys()].map((file) => path.basename(file)).sort();
if (JSON.stringify(files) !== JSON.stringify(manifestNames)) {
  console.error("review core file list differs from server/src/review/core.sha256");
  process.exit(1);
}
let failed = false;
for (const name of files) {
  const file = `server/src/review/core/${name}`;
  const hash = crypto.createHash("sha256").update(fs.readFileSync(path.join(coreDir, name))).digest("hex");
  if (hash !== expected.get(file)) {
    failed = true;
    console.error(`${name} differs from its manifest hash`);
  }
}
if (failed) process.exit(1);
console.log(`review core matches its manifest (${files.length} files)`);
