import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { licenseFindings } from "../src/review/license-audit.js";

function tempRepo() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-license-"));
}

function write(repo, rel, content) {
  const full = path.join(repo, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

test("flags a copyleft dependency license", () => {
  const repo = tempRepo();
  write(repo, "package-lock.json", JSON.stringify({
    packages: {
      "node_modules/example": { version: "1.0.0", license: "GPL-3.0" },
    },
  }, null, 2));
  const findings = licenseFindings(repo);
  assert.ok(findings.some((finding) => finding.rule_id === "det.license.copyleft"));
  assert.equal(findings.find((finding) => finding.rule_id === "det.license.copyleft").severity, "high");
});

test("does not flag a permissive license", () => {
  const repo = tempRepo();
  write(repo, "package-lock.json", JSON.stringify({
    packages: {
      "node_modules/example": { version: "1.0.0", license: "MIT" },
    },
  }, null, 2));
  assert.deepEqual(licenseFindings(repo), []);
});

test("flags an unknown dependency license", () => {
  const repo = tempRepo();
  write(repo, "package-lock.json", JSON.stringify({
    packages: {
      "node_modules/example": { version: "1.0.0" },
    },
  }, null, 2));
  assert.ok(licenseFindings(repo).some((finding) => finding.rule_id === "det.license.unknown"));
});
