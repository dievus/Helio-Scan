import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  buildCycloneDxSbom,
  lockfileIntegrityFindings,
  registryTransportFindings,
  supplyChainFindings,
  typosquatFindings,
} from "../src/review/supply-chain.js";

function tempRepo() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-supply-"));
}

function write(repo, rel, content) {
  const full = path.join(repo, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

function ids(findings) {
  return findings.map((finding) => finding.rule_id);
}

test("detects a typosquat of a popular npm package", () => {
  const repo = tempRepo();
  write(repo, "package.json", JSON.stringify({
    dependencies: { expres: "^4.0.0", lodash: "^4.0.0" },
  }, null, 2));
  const findings = typosquatFindings(repo);
  assert.ok(ids(findings).includes("det.supply.typosquat"));
  assert.ok(findings.some((finding) => /expres/.test(finding.title)));
  assert.ok(!findings.some((finding) => /lodash/.test(finding.title)));
});

test("detects a separator-only typosquat", () => {
  const repo = tempRepo();
  write(repo, "requirements.txt", "req-ests==2.0.0\n");
  const findings = typosquatFindings(repo);
  assert.ok(ids(findings).includes("det.supply.typosquat"));
});

test("does not flag an exact popular dependency", () => {
  const repo = tempRepo();
  write(repo, "package.json", JSON.stringify({ dependencies: { express: "^4.0.0" } }, null, 2));
  assert.deepEqual(typosquatFindings(repo), []);
});

test("detects npm lockfile entries without integrity hashes", () => {
  const repo = tempRepo();
  write(repo, "package-lock.json", JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "node_modules/express": { version: "4.0.0", resolved: "https://registry.npmjs.org/express/-/express-4.0.0.tgz" },
    },
  }, null, 2));
  const findings = lockfileIntegrityFindings(repo);
  assert.ok(ids(findings).includes("det.supply.lockfile_integrity"));
});

test("does not flag npm lockfile entries with integrity hashes", () => {
  const repo = tempRepo();
  write(repo, "package-lock.json", JSON.stringify({
    packages: {
      "node_modules/express": { version: "4.0.0", resolved: "https://registry.npmjs.org/express/-/express-4.0.0.tgz", integrity: "sha512-abc" },
    },
  }, null, 2));
  assert.deepEqual(lockfileIntegrityFindings(repo), []);
});

test("detects a missing go.sum", () => {
  const repo = tempRepo();
  write(repo, "go.mod", "module acme.com/app\nrequire github.com/pkg/errors v0.9.1\n");
  assert.ok(ids(lockfileIntegrityFindings(repo)).includes("det.supply.lockfile_integrity"));
});

test("detects a plain HTTP package URL", () => {
  const repo = tempRepo();
  write(repo, "package-lock.json", JSON.stringify({
    packages: {
      "node_modules/express": { version: "4.0.0", resolved: "http://registry.npmjs.org/express/-/express-4.0.0.tgz", integrity: "sha512-abc" },
    },
  }, null, 2));
  const findings = registryTransportFindings(repo);
  assert.ok(ids(findings).includes("det.supply.transport"));
  assert.equal(findings[0].severity, "high");
});

test("supplyChainFindings combines the checks", () => {
  const repo = tempRepo();
  write(repo, "package.json", JSON.stringify({ dependencies: { expres: "^4.0.0" } }, null, 2));
  write(repo, "package-lock.json", JSON.stringify({
    packages: {
      "node_modules/expres": { resolved: "http://registry.npmjs.org/expres/-/expres-4.0.0.tgz" },
    },
  }, null, 2));
  const ruleIds = ids(supplyChainFindings(repo));
  assert.ok(ruleIds.includes("det.supply.typosquat"));
  assert.ok(ruleIds.includes("det.supply.lockfile_integrity"));
  assert.ok(ruleIds.includes("det.supply.transport"));
});

test("detects insecure dependency sources", () => {
  const repo = tempRepo();
  write(repo, "package.json", JSON.stringify({
    dependencies: {
      evil: "git://example.com/evil.git",
      local: "file:../local-package",
    },
  }, null, 2));
  const findings = supplyChainFindings(repo);
  assert.ok(findings.some((finding) => finding.rule_id === "det.supply.insecure_source" && /git:\/\//.test(finding.evidence[0].excerpt)));
});

test("does not flag an HTTPS dependency source", () => {
  const repo = tempRepo();
  write(repo, "package.json", JSON.stringify({
    dependencies: { express: "https://registry.npmjs.org/express/-/express-4.0.0.tgz" },
  }, null, 2));
  assert.deepEqual(supplyChainFindings(repo), []);
});

test("builds a CycloneDX SBOM from lockfiles", () => {
  const repo = tempRepo();
  write(repo, "package-lock.json", JSON.stringify({
    packages: {
      "": { name: "app" },
      "node_modules/express": { version: "4.0.0" },
      "node_modules/lodash": { version: "4.17.21" },
    },
  }, null, 2));
  const sbom = buildCycloneDxSbom(repo);
  assert.equal(sbom.bomFormat, "CycloneDX");
  assert.equal(sbom.specVersion, "1.5");
  assert.ok(sbom.components.some((component) => component.name === "express" && component.purl === "pkg:npm/express@4.0.0"));
  assert.ok(sbom.components.some((component) => component.name === "lodash"));
});
