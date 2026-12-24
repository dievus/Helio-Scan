import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { applicationCveFindings } from "../src/review/application-cve.js";

function tempRepo(name = "gitea-main") {
  return fs.mkdtempSync(path.join(os.tmpdir(), `helio-scan-${name}-`));
}

function write(repo, rel, content) {
  const full = path.join(repo, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

test("flags Gitea 1.27.2 as affected by CVE-2026-66877", () => {
  const repo = tempRepo();
  write(repo, "VERSION", "1.27.2\n");
  write(repo, "go.mod", "module code.gitea.io/gitea\n\ngo 1.24\n");

  const findings = applicationCveFindings(repo);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].rule_id, "det.app.cve");
  assert.equal(findings[0].cve, "CVE-2026-66877");
  assert.equal(findings[0].severity, "high");
  assert.match(findings[0].evidence[0].path, /VERSION$/);
  assert.match(findings[0].impact, /1\.27\.2/);
});

test("does not flag the fixed Gitea version", () => {
  const repo = tempRepo();
  write(repo, "VERSION", "1.27.3\n");
  write(repo, "go.mod", "module code.gitea.io/gitea\n\ngo 1.24\n");
  assert.deepEqual(applicationCveFindings(repo), []);
});

test("does not flag a newer Gitea version", () => {
  const repo = tempRepo();
  write(repo, "VERSION", "1.28.0\n");
  write(repo, "go.mod", "module code.gitea.io/gitea\n\ngo 1.24\n");
  assert.deepEqual(applicationCveFindings(repo), []);
});

test("does not flag an unrelated product at the same version", () => {
  const repo = tempRepo("other-app");
  write(repo, "VERSION", "1.27.2\n");
  write(repo, "package.json", JSON.stringify({ name: "other-app", version: "1.27.2" }));
  assert.deepEqual(applicationCveFindings(repo), []);
});

test("detects the version from a Makefile when VERSION is absent", () => {
  const repo = tempRepo();
  write(repo, "Makefile", "VERSION ?= 1.27.2\n");
  write(repo, "go.mod", "module code.gitea.io/gitea\n\ngo 1.24\n");
  const findings = applicationCveFindings(repo);
  assert.equal(findings.length, 1);
  assert.match(findings[0].evidence[0].path, /Makefile$/);
});

test("detects the version from a Compose image tag", () => {
  const repo = tempRepo();
  write(repo, "docker-compose.yml", "services:\n  gitea:\n    image: gitea/gitea:1.27.2\n");
  const findings = applicationCveFindings(repo);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].cve, "CVE-2026-66877");
  assert.match(findings[0].evidence[0].path, /docker-compose\.yml$/);
});
