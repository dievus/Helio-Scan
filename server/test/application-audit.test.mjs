import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { collectApplicationAudit, normalizeOsvAdvisories } from "../src/review/application-audit.js";
import { applicationCveFindings } from "../src/review/application-cve.js";

function tempRepo() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "helio-scan-app-audit-"));
}

function write(repo, rel, content) {
  const full = path.join(repo, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

function giteaRepo(version = "1.27.2") {
  const repo = tempRepo();
  write(repo, "VERSION", `${version}\n`);
  write(repo, "go.mod", "module code.gitea.io/gitea\n\ngo 1.24\n");
  return repo;
}

test("normalizes OSV advisories with severity and fixed version", () => {
  const advisories = normalizeOsvAdvisories({
    vulns: [{
      id: "CVE-2026-66877",
      summary: "Fork PR approval bypass",
      details: "Approval state is not re-checked.",
      severity: [{ type: "CVSS_V3", score: "8.1" }],
      affected: [{ ranges: [{ events: [{ introduced: "0" }, { fixed: "1.27.3" }] }] }],
      references: [{ url: "https://example.com/advisory" }],
    }],
  });
  assert.equal(advisories.length, 1);
  assert.equal(advisories[0].id, "CVE-2026-66877");
  assert.equal(advisories[0].severity, "high");
  assert.equal(advisories[0].fixed, "1.27.3");
  assert.deepEqual(advisories[0].references, ["https://example.com/advisory"]);
});

test("queries OSV for the detected application version", async () => {
  const repo = giteaRepo();
  const requests = [];
  const fetchImpl = async (url, options) => {
    requests.push({ url, body: JSON.parse(options.body) });
    return {
      ok: true,
      status: 200,
      json: async () => ({
        vulns: [{
          id: "CVE-2026-66877",
          summary: "Fork PR approval bypass",
          severity: [{ type: "CVSS_V3", score: "8.1" }],
          affected: [{ ranges: [{ events: [{ fixed: "1.27.3" }] }] }],
        }],
      }),
    };
  };
  const audits = await collectApplicationAudit(repo, { fetchImpl });
  assert.equal(audits.length, 1);
  assert.equal(audits[0].total, 1);
  assert.equal(audits[0].product, "code.gitea.io/gitea");
  assert.equal(audits[0].version, "1.27.2");
  assert.equal(requests[0].body.package.name, "code.gitea.io/gitea");
  assert.equal(requests[0].body.package.ecosystem, "Go");
  assert.equal(requests[0].body.version, "1.27.2");
});

test("reports an OSV lookup failure without throwing", async () => {
  const repo = giteaRepo();
  const audits = await collectApplicationAudit(repo, {
    fetchImpl: async () => { throw new Error("offline"); },
  });
  assert.equal(audits.length, 1);
  assert.match(audits[0].error, /offline/);
});

test("merges OSV advisories into application CVE findings", () => {
  const repo = giteaRepo();
  const findings = applicationCveFindings(repo, {
    application_advisories: [{
      id: "CVE-2026-99999",
      summary: "Example application advisory",
      severity: "critical",
      fixed: "1.27.4",
      references: ["https://example.com"],
    }],
  });
  assert.ok(findings.some((finding) => finding.cve === "CVE-2026-99999"));
  assert.ok(findings.some((finding) => finding.cve === "CVE-2026-66877"));
  const merged = findings.find((finding) => finding.cve === "CVE-2026-99999");
  assert.equal(merged.severity, "critical");
  assert.match(merged.impact, /1\.27\.2/);
});
